-- =============================================================================
-- Portal do Candidato — Topo do Saber (projeto topodosaberrvs)
-- Cole este arquivo no SQL Editor do Supabase → Run
-- Não mexe no SIGA EDUCA. Schema `portal` fica fora da Data API.
--
-- Depois de criar as tabelas, importe alunos assim (um por linha):
--
--   select portal.upsert_candidato(
--     'obgeoinfo',          -- slug da olimpíada
--     'Nome Completo',
--     '000.000.000-00',     -- CPF (com ou sem máscara)
--     'ABC123',             -- código de prova (null na ONC)
--     null,                 -- url do cartão (null = gera sozinho na ONC)
--     false                 -- is_teste
--   );
--
-- Ou cole vários de uma vez em portal.importacao e rode:
--   select * from portal.processar_importacao();
--
-- Consulta do site: select public.consultar_prova('000.000.000-00', 'obgeoinfo');
-- =============================================================================

create extension if not exists pgcrypto with schema extensions;

create schema if not exists portal;

revoke all on schema portal from public;
revoke all on schema portal from anon, authenticated;
grant usage on schema portal to postgres, service_role;

-- ---------------------------------------------------------------------------
-- Tabelas
-- ---------------------------------------------------------------------------

create table if not exists portal.olimpiadas (
  id uuid primary key default gen_random_uuid(),
  slug text not null unique,
  nome text not null,
  tipo text not null default 'prova'
    check (tipo in ('prova', 'cartao')),
  url_prova text,
  ativa boolean not null default true,
  created_at timestamptz not null default now()
);

comment on table portal.olimpiadas is 'Olimpíadas do portal. slug: obgeoinfo | onc';

create table if not exists portal.candidatos (
  id uuid primary key default gen_random_uuid(),
  olimpiada_id uuid not null references portal.olimpiadas (id) on delete cascade,
  nome text not null,
  cpf_hmac bytea,
  cpf_mascarado text,
  url_cartao text,
  is_teste boolean not null default false,
  created_at timestamptz not null default now(),
  constraint candidatos_cpf_hmac_len check (cpf_hmac is null or octet_length(cpf_hmac) = 32),
  constraint candidatos_olimpiada_cpf_hmac_uidx unique (olimpiada_id, cpf_hmac)
);

create index if not exists candidatos_olimpiada_idx on portal.candidatos (olimpiada_id);

comment on table portal.candidatos is 'CPF não fica em texto puro: HMAC + máscara 000.***.***-00';

create table if not exists portal.codigos_acesso (
  id uuid primary key default gen_random_uuid(),
  candidato_id uuid not null references portal.candidatos (id) on delete cascade,
  codigo text not null,
  created_at timestamptz not null default now(),
  constraint codigos_acesso_codigo_chk check (length(codigo) between 4 and 32),
  constraint codigos_acesso_candidato_codigo_uidx unique (candidato_id, codigo)
);

create unique index if not exists codigos_acesso_codigo_uidx
  on portal.codigos_acesso (codigo);

create table if not exists portal.consultas_log (
  id bigint generated always as identity primary key,
  olimpiada_id uuid references portal.olimpiadas (id) on delete set null,
  cpf_hmac bytea not null,
  ip_hash bytea,
  encontrado boolean not null,
  created_at timestamptz not null default now()
);

create index if not exists consultas_log_created_idx
  on portal.consultas_log (created_at desc);

create table if not exists portal.rate_limit (
  chave text primary key,
  tentativas integer not null default 1,
  janela_inicio timestamptz not null default now()
);

create table if not exists portal.secrets (
  nome text primary key,
  valor text not null
);

create table if not exists portal.importacao (
  id bigint generated always as identity primary key,
  olimpiada_slug text not null,
  nome text not null,
  cpf text,
  codigo text,
  url_cartao text,
  is_teste boolean not null default false,
  processado boolean not null default false,
  erro text,
  created_at timestamptz not null default now()
);

comment on table portal.importacao is
  'Área de colagem. Preencha e rode: select * from portal.processar_importacao();';

insert into portal.secrets (nome, valor)
values ('cpf_hmac_key', encode(extensions.gen_random_bytes(32), 'hex'))
on conflict (nome) do nothing;

-- ---------------------------------------------------------------------------
-- RLS (sem policies públicas = o site não lê as tabelas direto)
-- ---------------------------------------------------------------------------

alter table portal.olimpiadas enable row level security;
alter table portal.candidatos enable row level security;
alter table portal.codigos_acesso enable row level security;
alter table portal.consultas_log enable row level security;
alter table portal.rate_limit enable row level security;
alter table portal.secrets enable row level security;
alter table portal.importacao enable row level security;

alter table portal.olimpiadas force row level security;
alter table portal.candidatos force row level security;
alter table portal.codigos_acesso force row level security;
alter table portal.consultas_log force row level security;
alter table portal.rate_limit force row level security;
alter table portal.secrets force row level security;
alter table portal.importacao force row level security;

revoke all on all tables in schema portal from public, anon, authenticated;
grant all on all tables in schema portal to postgres, service_role;
grant all on all sequences in schema portal to postgres, service_role;

insert into portal.olimpiadas (slug, nome, tipo, url_prova)
values
  (
    'obgeoinfo',
    'Olimpíada Brasileira de Geoinformação',
    'prova',
    'https://prova.olimpiadadegeoinformacao.com.br/'
  ),
  (
    'onc',
    'Olimpíada Nacional de Ciências',
    'cartao',
    null
  )
on conflict (slug) do update
  set nome = excluded.nome,
      tipo = excluded.tipo,
      url_prova = excluded.url_prova;

-- ---------------------------------------------------------------------------
-- Funções internas
-- ---------------------------------------------------------------------------

create or replace function portal.normalize_cpf(p_cpf text)
returns text
language sql
immutable
set search_path = ''
as $$
  select nullif(substring(regexp_replace(coalesce(p_cpf, ''), '\D', '', 'g') from 1 for 11), '');
$$;

create or replace function portal.mask_cpf(p_digits text)
returns text
language sql
immutable
set search_path = ''
as $$
  select case
    when p_digits is not null and length(p_digits) = 11 then
      substr(p_digits, 1, 3) || '.***.***-' || substr(p_digits, 10, 2)
    else null
  end;
$$;

create or replace function portal.cpf_hmac(p_digits text)
returns bytea
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_key text;
begin
  if p_digits is null or length(p_digits) <> 11 then
    return null;
  end if;
  select s.valor into v_key from portal.secrets s where s.nome = 'cpf_hmac_key';
  if v_key is null then
    raise exception 'cpf_hmac_key missing';
  end if;
  return extensions.hmac(convert_to(p_digits, 'UTF8'), convert_to(v_key, 'UTF8'), 'sha256');
end;
$$;

create or replace function portal.client_ip()
returns text
language sql
stable
set search_path = ''
as $$
  select coalesce(
    nullif(current_setting('request.headers', true), '')::json ->> 'cf-connecting-ip',
    split_part(coalesce(nullif(current_setting('request.headers', true), '')::json ->> 'x-forwarded-for', ''), ',', 1),
    nullif(current_setting('request.headers', true), '')::json ->> 'x-real-ip',
    'unknown'
  );
$$;

create or replace function portal.check_rate_limit(p_chave text, p_max integer, p_janela interval)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_row portal.rate_limit%rowtype;
begin
  insert into portal.rate_limit (chave, tentativas, janela_inicio)
  values (p_chave, 1, now())
  on conflict (chave) do update
    set tentativas = case
      when portal.rate_limit.janela_inicio < now() - p_janela then 1
      else portal.rate_limit.tentativas + 1
    end,
        janela_inicio = case
      when portal.rate_limit.janela_inicio < now() - p_janela then now()
      else portal.rate_limit.janela_inicio
    end
  returning * into v_row;

  return v_row.tentativas <= p_max;
end;
$$;

-- Importação manual (SQL Editor). Não conceder a anon.
create or replace function portal.upsert_candidato(
  p_olimpiada_slug text,
  p_nome text,
  p_cpf text,
  p_codigo text default null,
  p_url_cartao text default null,
  p_is_teste boolean default false
)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_olimpiada portal.olimpiadas%rowtype;
  v_digits text;
  v_hmac bytea;
  v_id uuid;
  v_url text;
  v_codigo text;
begin
  select * into v_olimpiada
  from portal.olimpiadas o
  where o.slug = p_olimpiada_slug;

  if v_olimpiada.id is null then
    raise exception 'olimpiada_not_found: %', p_olimpiada_slug;
  end if;

  v_digits := portal.normalize_cpf(p_cpf);
  v_codigo := nullif(btrim(coalesce(p_codigo, '')), '');
  v_url := nullif(btrim(coalesce(p_url_cartao, '')), '');

  if v_url is null and v_olimpiada.tipo = 'cartao' and v_digits is not null then
    v_url := 'cartoes-onc/' || encode(extensions.digest(convert_to(v_digits, 'UTF8'), 'sha256'), 'hex') || '.jpg';
  end if;

  if v_digits is not null and length(v_digits) = 11 then
    v_hmac := portal.cpf_hmac(v_digits);

    insert into portal.candidatos (olimpiada_id, nome, cpf_hmac, cpf_mascarado, url_cartao, is_teste)
    values (v_olimpiada.id, btrim(p_nome), v_hmac, portal.mask_cpf(v_digits), v_url, coalesce(p_is_teste, false))
    on conflict (olimpiada_id, cpf_hmac)
    do update set
      nome = excluded.nome,
      url_cartao = coalesce(excluded.url_cartao, portal.candidatos.url_cartao),
      is_teste = portal.candidatos.is_teste or excluded.is_teste
    returning id into v_id;
  else
    select c.id into v_id
    from portal.candidatos c
    where c.olimpiada_id = v_olimpiada.id
      and c.nome = btrim(p_nome)
      and c.cpf_hmac is null
    limit 1;

    if v_id is null then
      insert into portal.candidatos (olimpiada_id, nome, cpf_hmac, cpf_mascarado, url_cartao, is_teste)
      values (v_olimpiada.id, btrim(p_nome), null, null, v_url, coalesce(p_is_teste, false))
      returning id into v_id;
    else
      update portal.candidatos
      set url_cartao = coalesce(v_url, url_cartao)
      where id = v_id;
    end if;
  end if;

  if v_codigo is not null then
    insert into portal.codigos_acesso (candidato_id, codigo)
    values (v_id, v_codigo)
    on conflict (candidato_id, codigo) do nothing;
  end if;

  return v_id;
end;
$$;

revoke all on function portal.upsert_candidato(text, text, text, text, text, boolean) from public, anon, authenticated;
grant execute on function portal.upsert_candidato(text, text, text, text, text, boolean) to postgres, service_role;

create or replace function portal.processar_importacao()
returns table (ok integer, erros integer)
language plpgsql
security definer
set search_path = ''
as $$
declare
  r portal.importacao%rowtype;
  v_ok integer := 0;
  v_err integer := 0;
begin
  for r in
    select * from portal.importacao i
    where i.processado = false
    order by i.id
  loop
    begin
      perform portal.upsert_candidato(
        r.olimpiada_slug,
        r.nome,
        r.cpf,
        r.codigo,
        r.url_cartao,
        r.is_teste
      );
      update portal.importacao
      set processado = true, erro = null
      where id = r.id;
      v_ok := v_ok + 1;
    exception when others then
      update portal.importacao
      set erro = sqlerrm
      where id = r.id;
      v_err := v_err + 1;
    end;
  end loop;

  return query select v_ok, v_err;
end;
$$;

revoke all on function portal.processar_importacao() from public, anon, authenticated;
grant execute on function portal.processar_importacao() to postgres, service_role;

-- ---------------------------------------------------------------------------
-- RPC pública (única forma de o site consultar)
-- ---------------------------------------------------------------------------

create or replace function public.consultar_prova(p_cpf text, p_olimpiada text default 'obgeoinfo')
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_digits text;
  v_hmac bytea;
  v_ip text;
  v_olimpiada portal.olimpiadas%rowtype;
  v_candidato portal.candidatos%rowtype;
  v_codigos jsonb;
  v_ok boolean;
begin
  v_digits := portal.normalize_cpf(p_cpf);
  v_ip := portal.client_ip();

  v_ok := portal.check_rate_limit('ip:' || v_ip, 30, interval '10 minutes');
  if not v_ok then
    return jsonb_build_object('found', false, 'error', 'rate_limited');
  end if;

  if v_digits is null or length(v_digits) <> 11 then
    return jsonb_build_object('found', false);
  end if;

  v_ok := portal.check_rate_limit('cpf:' || v_digits, 8, interval '10 minutes');
  if not v_ok then
    return jsonb_build_object('found', false, 'error', 'rate_limited');
  end if;

  select * into v_olimpiada
  from portal.olimpiadas
  where slug = coalesce(nullif(p_olimpiada, ''), 'obgeoinfo')
    and ativa = true;

  if v_olimpiada.id is null then
    return jsonb_build_object('found', false);
  end if;

  v_hmac := portal.cpf_hmac(v_digits);

  select * into v_candidato
  from portal.candidatos
  where olimpiada_id = v_olimpiada.id
    and cpf_hmac = v_hmac;

  insert into portal.consultas_log (olimpiada_id, cpf_hmac, ip_hash, encontrado)
  values (
    v_olimpiada.id,
    v_hmac,
    extensions.digest(convert_to(v_ip, 'UTF8'), 'sha256'),
    v_candidato.id is not null
  );

  if v_candidato.id is null then
    return jsonb_build_object('found', false);
  end if;

  select coalesce(jsonb_agg(c.codigo order by c.codigo), '[]'::jsonb)
    into v_codigos
  from portal.codigos_acesso c
  where c.candidato_id = v_candidato.id;

  return jsonb_build_object(
    'found', true,
    'tipo', v_olimpiada.tipo,
    'nome', v_candidato.nome,
    'cpf_mascarado', v_candidato.cpf_mascarado,
    'codigos', v_codigos,
    'url_prova', v_olimpiada.url_prova,
    'url_cartao', v_candidato.url_cartao
  );
end;
$$;

comment on function public.consultar_prova(text, text) is
  'Consulta pública por CPF. Não lista candidatos. Rate limit por IP e CPF.';

revoke all on function public.consultar_prova(text, text) from public;
grant execute on function public.consultar_prova(text, text) to anon, authenticated;

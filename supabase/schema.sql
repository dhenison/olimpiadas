-- =============================================================================
-- OBgeoinformacao.sql
-- Origem: OBgeoinformacao.xlsx
-- Como usar: SQL Editor do Supabase → colar este arquivo inteiro → Run
-- Busca depois: select public.consultar_prova('949.588.662-72');
-- =============================================================================
-- Se as tabelas já existirem (erro 42P07), este bloco apaga só o schema obgeo
-- e recria tudo. Não mexe em outras tabelas do projeto.
-- =============================================================================

drop function if exists public.consultar_prova(text, text);
drop schema if exists obgeo cascade;

-- =============================================================================
-- Olimpíada Brasileira de Geoinformação
-- Cole este arquivo no SQL Editor do Supabase (New query → Run).
-- Planilha de origem: OBgeoinformacao.xlsx (Nome, Codigo_Prova, CPF)
-- =============================================================================
-- Segurança:
--   • Schema `obgeo` fora da Data API (anon/authenticated não leem as tabelas)
--   • RLS + FORCE RLS em todas as tabelas (nenhuma policy para o público)
--   • CPF não fica em texto puro: só HMAC-SHA256 + máscara 000.***.***-00
--   • Consulta pública: rpc consultar_prova(cpf) — devolve 1 resultado ou vazio
--   • Rate limit por IP (30/10 min) e por CPF (8/10 min)
-- =============================================================================

create extension if not exists pgcrypto with schema extensions;

create schema if not exists obgeo;

revoke all on schema obgeo from public;
revoke all on schema obgeo from anon, authenticated;
grant usage on schema obgeo to postgres, service_role;

-- ---------------------------------------------------------------------------
-- Tabelas
-- ---------------------------------------------------------------------------

create table obgeo.olimpiadas (
  id uuid primary key default gen_random_uuid(),
  slug text not null unique,
  nome text not null,
  url_prova text not null,
  ativa boolean not null default true,
  created_at timestamptz not null default now()
);

create table obgeo.candidatos (
  id uuid primary key default gen_random_uuid(),
  olimpiada_id uuid not null references obgeo.olimpiadas (id) on delete cascade,
  nome text not null,
  cpf_hmac bytea,
  cpf_mascarado text,
  is_teste boolean not null default false,
  created_at timestamptz not null default now(),
  constraint candidatos_cpf_hmac_len check (cpf_hmac is null or octet_length(cpf_hmac) = 32),
  constraint candidatos_olimpiada_cpf_hmac_uidx unique (olimpiada_id, cpf_hmac)
);

create index candidatos_olimpiada_idx on obgeo.candidatos (olimpiada_id);

create table obgeo.codigos_acesso (
  id uuid primary key default gen_random_uuid(),
  candidato_id uuid not null references obgeo.candidatos (id) on delete cascade,
  codigo text not null,
  created_at timestamptz not null default now(),
  constraint codigos_acesso_codigo_chk check (length(codigo) between 4 and 32),
  constraint codigos_acesso_candidato_codigo_uidx unique (candidato_id, codigo),
  constraint codigos_acesso_codigo_uidx unique (codigo)
);

create table obgeo.consultas_log (
  id bigint generated always as identity primary key,
  olimpiada_id uuid references obgeo.olimpiadas (id) on delete set null,
  cpf_hmac bytea not null,
  ip_hash bytea,
  encontrado boolean not null,
  created_at timestamptz not null default now()
);

create index consultas_log_created_idx on obgeo.consultas_log (created_at desc);

create table obgeo.rate_limit (
  chave text primary key,
  tentativas integer not null default 1,
  janela_inicio timestamptz not null default now()
);

create table obgeo.secrets (
  nome text primary key,
  valor text not null
);

insert into obgeo.secrets (nome, valor)
values ('cpf_hmac_key', encode(extensions.gen_random_bytes(32), 'hex'))
on conflict (nome) do nothing;

-- ---------------------------------------------------------------------------
-- RLS (sem policies públicas = ninguém lê/grava pela API)
-- ---------------------------------------------------------------------------

alter table obgeo.olimpiadas enable row level security;
alter table obgeo.candidatos enable row level security;
alter table obgeo.codigos_acesso enable row level security;
alter table obgeo.consultas_log enable row level security;
alter table obgeo.rate_limit enable row level security;
alter table obgeo.secrets enable row level security;

alter table obgeo.olimpiadas force row level security;
alter table obgeo.candidatos force row level security;
alter table obgeo.codigos_acesso force row level security;
alter table obgeo.consultas_log force row level security;
alter table obgeo.rate_limit force row level security;
alter table obgeo.secrets force row level security;

revoke all on all tables in schema obgeo from public, anon, authenticated;
grant all on all tables in schema obgeo to postgres, service_role;
grant all on all sequences in schema obgeo to postgres, service_role;

insert into obgeo.olimpiadas (slug, nome, url_prova)
values (
  'obgeoinfo',
  'Olimpíada Brasileira de Geoinformação',
  'https://prova.olimpiadadegeoinformacao.com.br/'
)
on conflict (slug) do nothing;

-- ---------------------------------------------------------------------------
-- Funções internas
-- ---------------------------------------------------------------------------

create or replace function obgeo.normalize_cpf(p_cpf text)
returns text
language sql
immutable
set search_path = ''
as $$
  select nullif(substring(regexp_replace(coalesce(p_cpf, ''), '\D', '', 'g') from 1 for 11), '');
$$;

create or replace function obgeo.mask_cpf(p_digits text)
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

create or replace function obgeo.cpf_hmac(p_digits text)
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
  select s.valor into v_key from obgeo.secrets s where s.nome = 'cpf_hmac_key';
  if v_key is null then
    raise exception 'cpf_hmac_key missing';
  end if;
  return extensions.hmac(convert_to(p_digits, 'UTF8'), convert_to(v_key, 'UTF8'), 'sha256');
end;
$$;

create or replace function obgeo.client_ip()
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

create or replace function obgeo.check_rate_limit(p_chave text, p_max integer, p_janela interval)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_row obgeo.rate_limit%rowtype;
begin
  insert into obgeo.rate_limit (chave, tentativas, janela_inicio)
  values (p_chave, 1, now())
  on conflict (chave) do update
    set tentativas = case
      when obgeo.rate_limit.janela_inicio < now() - p_janela then 1
      else obgeo.rate_limit.tentativas + 1
    end,
        janela_inicio = case
      when obgeo.rate_limit.janela_inicio < now() - p_janela then now()
      else obgeo.rate_limit.janela_inicio
    end
  returning * into v_row;

  return v_row.tentativas <= p_max;
end;
$$;

-- Importação (SQL Editor / service_role). Não conceder a anon.
create or replace function obgeo.upsert_candidato(
  p_olimpiada_slug text,
  p_nome text,
  p_cpf text,
  p_codigo text,
  p_is_teste boolean default false
)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_olimpiada_id uuid;
  v_digits text;
  v_hmac bytea;
  v_id uuid;
begin
  select o.id into v_olimpiada_id
  from obgeo.olimpiadas o
  where o.slug = p_olimpiada_slug;

  if v_olimpiada_id is null then
    raise exception 'olimpiada_not_found';
  end if;

  v_digits := obgeo.normalize_cpf(p_cpf);

  if v_digits is not null and length(v_digits) = 11 then
    v_hmac := obgeo.cpf_hmac(v_digits);

    insert into obgeo.candidatos (olimpiada_id, nome, cpf_hmac, cpf_mascarado, is_teste)
    values (v_olimpiada_id, p_nome, v_hmac, obgeo.mask_cpf(v_digits), coalesce(p_is_teste, false))
    on conflict (olimpiada_id, cpf_hmac)
    do update set
      nome = excluded.nome,
      is_teste = obgeo.candidatos.is_teste or excluded.is_teste
    returning id into v_id;
  else
    select c.id into v_id
    from obgeo.candidatos c
    where c.olimpiada_id = v_olimpiada_id
      and c.nome = p_nome
      and c.cpf_hmac is null
    limit 1;

    if v_id is null then
      insert into obgeo.candidatos (olimpiada_id, nome, cpf_hmac, cpf_mascarado, is_teste)
      values (v_olimpiada_id, p_nome, null, null, coalesce(p_is_teste, false))
      returning id into v_id;
    end if;
  end if;

  insert into obgeo.codigos_acesso (candidato_id, codigo)
  values (v_id, p_codigo)
  on conflict (candidato_id, codigo) do nothing;

  return v_id;
end;
$$;

revoke all on function obgeo.upsert_candidato(text, text, text, text, boolean) from public, anon, authenticated;
grant execute on function obgeo.upsert_candidato(text, text, text, text, boolean) to postgres, service_role;

-- ---------------------------------------------------------------------------
-- RPC pública (única forma de o site consultar)
-- ---------------------------------------------------------------------------
-- Exemplo: select public.consultar_prova('949.588.662-72');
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
  v_olimpiada obgeo.olimpiadas%rowtype;
  v_candidato obgeo.candidatos%rowtype;
  v_codigos jsonb;
  v_ok boolean;
begin
  v_digits := obgeo.normalize_cpf(p_cpf);
  v_ip := obgeo.client_ip();

  v_ok := obgeo.check_rate_limit('ip:' || v_ip, 30, interval '10 minutes');
  if not v_ok then
    return jsonb_build_object('found', false, 'error', 'rate_limited');
  end if;

  if v_digits is null or length(v_digits) <> 11 then
    return jsonb_build_object('found', false);
  end if;

  v_ok := obgeo.check_rate_limit('cpf:' || v_digits, 8, interval '10 minutes');
  if not v_ok then
    return jsonb_build_object('found', false, 'error', 'rate_limited');
  end if;

  select * into v_olimpiada
  from obgeo.olimpiadas
  where slug = coalesce(nullif(p_olimpiada, ''), 'obgeoinfo')
    and ativa = true;

  if v_olimpiada.id is null then
    return jsonb_build_object('found', false);
  end if;

  v_hmac := obgeo.cpf_hmac(v_digits);

  select * into v_candidato
  from obgeo.candidatos
  where olimpiada_id = v_olimpiada.id
    and cpf_hmac = v_hmac;

  insert into obgeo.consultas_log (olimpiada_id, cpf_hmac, ip_hash, encontrado)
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
  from obgeo.codigos_acesso c
  where c.candidato_id = v_candidato.id;

  return jsonb_build_object(
    'found', true,
    'nome', v_candidato.nome,
    'cpf_mascarado', v_candidato.cpf_mascarado,
    'codigos', v_codigos,
    'url_prova', v_olimpiada.url_prova
  );
end;
$$;

comment on function public.consultar_prova(text, text) is
  'Consulta pública por CPF. Não lista candidatos. Rate limit por IP e CPF.';

revoke all on function public.consultar_prova(text, text) from public;
grant execute on function public.consultar_prova(text, text) to anon, authenticated;


-- ---------------------------------------------------------------------------
-- Dados da planilha (449 registros) + cadastro de teste
-- ---------------------------------------------------------------------------

select obgeo.upsert_candidato('obgeoinfo', 'Adriele Rocha da Conceicao Costa', '08558013284', '9B3ET4', false);
select obgeo.upsert_candidato('obgeoinfo', 'Aiany Vitoria da Silva Machado', '04867776262', '2UF806', false);
select obgeo.upsert_candidato('obgeoinfo', 'Alec Miguel Dias Liberato', '01745135260', 'BI10Y6', false);
select obgeo.upsert_candidato('obgeoinfo', 'Amanda Morais Barros', '08478206299', 'X6JZUY', false);
select obgeo.upsert_candidato('obgeoinfo', 'Ana Beatriz Araujo Santos', '09362491290', '0OEDGD', false);
select obgeo.upsert_candidato('obgeoinfo', 'Ana Beatriz da Silva Anjos', '10149216270', 'LEX8PS', false);
select obgeo.upsert_candidato('obgeoinfo', 'Ana Beatriz Santos da Cunha', '03849943267', '7EQHR1', false);
select obgeo.upsert_candidato('obgeoinfo', 'Ana Clara Ferraz Mesquita', '08217900213', '0ITLR9', false);
select obgeo.upsert_candidato('obgeoinfo', 'Ana Clara Martins Cunha', '06178238207', 'Q7NP2I', false);
select obgeo.upsert_candidato('obgeoinfo', 'Ana Clara Mendes Araujo', '02766202242', 'JZG4F0', false);
select obgeo.upsert_candidato('obgeoinfo', 'Ana Ester dos Santos Silva', '10130653284', '64G4BZ', false);
select obgeo.upsert_candidato('obgeoinfo', 'Ana Karolina da Silva Borges', '08631686204', 'YCHYI8', false);
select obgeo.upsert_candidato('obgeoinfo', 'Ana Karollina Sousa Martins', '08078738293', 'PM21B2', false);
select obgeo.upsert_candidato('obgeoinfo', 'Ana Kelly de Oliveira Santos', '63219443354', '50WQB6', false);
select obgeo.upsert_candidato('obgeoinfo', 'Ana Kethellen Sampaio Almeida', '08874181205', '63HQYC', false);
select obgeo.upsert_candidato('obgeoinfo', 'Ana Kezia Santos de Paulo', '71059048108', '5DEFNV', false);
select obgeo.upsert_candidato('obgeoinfo', 'Ana Lara Rodrigues Silva', '04624539281', 'C2MHIY', false);
select obgeo.upsert_candidato('obgeoinfo', 'Ana Luiza Harmel Eloi', '05967488251', 'UK2PE5', false);
select obgeo.upsert_candidato('obgeoinfo', 'Ananda Goncalves Rodrigues', '04791563280', '7VFKNJ', false);
select obgeo.upsert_candidato('obgeoinfo', 'Ananda Sanielly Pereira da Silva', '03851355210', 'UVKWJ2', false);
select obgeo.upsert_candidato('obgeoinfo', 'Ana Vitoria Machado Galvao Ferreira', '09847982260', 'OR72SW', false);
select obgeo.upsert_candidato('obgeoinfo', 'Andre Mendes Lima Gomes', '62975093365', 'AIAT8N', false);
select obgeo.upsert_candidato('obgeoinfo', 'Andressa Borges Pereira', '07771302386', 'W1XAH2', false);
select obgeo.upsert_candidato('obgeoinfo', 'Angelina Costa dos Santos', '08092658269', 'F0HDOD', false);
select obgeo.upsert_candidato('obgeoinfo', 'Anna Clara Rocha Silva', '09899989240', 'FOSGOB', false);
select obgeo.upsert_candidato('obgeoinfo', 'Anna Victoria Cavalcante Gomes', '08532582281', '7V54DY', false);
select obgeo.upsert_candidato('obgeoinfo', 'Anne Sofia dos Santos Moraes', '70273597230', 'ZB7NMD', false);
select obgeo.upsert_candidato('obgeoinfo', 'Anny Gabrielly Souza Silva', '08534808260', 'Y9D4DJ', false);
select obgeo.upsert_candidato('obgeoinfo', 'Anny Gabrielly Souza Silva', '08534808260', 'AZ1546', false);
select obgeo.upsert_candidato('obgeoinfo', 'Antonio Wilsonn Ferreira de Sousa', '06064546247', 'E921FL', false);
select obgeo.upsert_candidato('obgeoinfo', 'Any Caroline Campelo Rodrigues', '09584414216', 'B97S2E', false);
select obgeo.upsert_candidato('obgeoinfo', 'Any Vitoria Dias da Silva', '07317357227', '6CCDJ3', false);
select obgeo.upsert_candidato('obgeoinfo', 'Arthur Alves de Sousa', '08368742188', 'Q86EAX', false);
select obgeo.upsert_candidato('obgeoinfo', 'Arthur Costa Alencar', '07868333278', 'QJPCJK', false);
select obgeo.upsert_candidato('obgeoinfo', 'Arthur dos Reis Sousa', '05422972210', 'D5ECEM', false);
select obgeo.upsert_candidato('obgeoinfo', 'Arthur Ferreira dos Santos', '70285169203', '65L7T3', false);
select obgeo.upsert_candidato('obgeoinfo', 'Arthur Gabriel Vieira Viana', '03029320200', '5BH3XN', false);
select obgeo.upsert_candidato('obgeoinfo', 'Artur Carvalho Vieira da Silva', '09317952224', 'GONO6R', false);
select obgeo.upsert_candidato('obgeoinfo', 'Avyla Maria Pereira da Encarnacao', '10070627207', 'N08BYH', false);
select obgeo.upsert_candidato('obgeoinfo', 'Ayla Sofia Nunes da Silva', '08896698138', '1NV8K6', false);
select obgeo.upsert_candidato('obgeoinfo', 'Barbara Sofia Silva Zica', '06617347226', 'M2E3E2', false);
select obgeo.upsert_candidato('obgeoinfo', 'Bianca de Sousa Araujo', '03205471245', '5FAJZG', false);
select obgeo.upsert_candidato('obgeoinfo', 'Bianca Dias da Silva', '08810733266', 'SIVAJX', false);
select obgeo.upsert_candidato('obgeoinfo', 'Bianca dos Reis Peixoto', '03353704205', 'V89EAR', false);
select obgeo.upsert_candidato('obgeoinfo', 'Bianny Carvalho da Silva', '03360026292', 'J335CW', false);
select obgeo.upsert_candidato('obgeoinfo', 'Bruna Campos Sousa', '10152833226', 'TWZ8HI', false);
select obgeo.upsert_candidato('obgeoinfo', 'Bruna Delmax da Silva', '08925833204', '2J3R7Y', false);
select obgeo.upsert_candidato('obgeoinfo', 'Bruna Mycaelle Assuncao Lourenco', '07559683282', 'DIN1LD', false);
select obgeo.upsert_candidato('obgeoinfo', 'Bruna Rayeli da Silva', '02426441208', '8F13L4', false);
select obgeo.upsert_candidato('obgeoinfo', 'Bruna Silva Dias', '07006029252', 'AAQJKH', false);
select obgeo.upsert_candidato('obgeoinfo', 'Bruno Rezende dos Santos', '04930930286', 'PKGAKH', false);
select obgeo.upsert_candidato('obgeoinfo', 'Bryan Emanuel Dias da Silva', '05315290298', 'YSW0FD', false);
select obgeo.upsert_candidato('obgeoinfo', 'Caique Coelho da Paz', '10700932208', 'WIK0SM', false);
select obgeo.upsert_candidato('obgeoinfo', 'Camile Vitoria Rodrigues Pinto da Silva', '05028959269', '9ISJHL', false);
select obgeo.upsert_candidato('obgeoinfo', 'Camily Vitoria Ferreira da Cunha', '09935375293', 'DUXM9C', false);
select obgeo.upsert_candidato('obgeoinfo', 'Carlos Eduardo Macedo do Nascimento', '10838013171', 'BB0Y5V', false);
select obgeo.upsert_candidato('obgeoinfo', 'Carlos Matheus Vieira dos Santos Silva', '07860726289', '8APMBH', false);
select obgeo.upsert_candidato('obgeoinfo', 'Caroline Ferreira Souza', '08987616207', '3D6O8J', false);
select obgeo.upsert_candidato('obgeoinfo', 'Caua da Costa Oliveira', '09613819223', '5RPFPZ', false);
select obgeo.upsert_candidato('obgeoinfo', 'Caua Henrique Pereira Costa Viana', '10360039146', '6LBI3M', false);
select obgeo.upsert_candidato('obgeoinfo', 'Caue Silva Nascimento', '09036526256', 'Q42W40', false);
select obgeo.upsert_candidato('obgeoinfo', 'Cecilia Rodrigues da Cruz', '07692741298', '3QF9KZ', false);
select obgeo.upsert_candidato('obgeoinfo', 'Christiano Ronaldo Sousa do Nascimento', '09002296240', 'XFDZUU', false);
select obgeo.upsert_candidato('obgeoinfo', 'Crislaine Gomes', '08156054202', 'KUZKNR', false);
select obgeo.upsert_candidato('obgeoinfo', 'Cyntia Laryssa Alves Rodrigues', '08785124206', 'D3CRIW', false);
select obgeo.upsert_candidato('obgeoinfo', 'Dafiny Rodrigues Silva', '02356224270', 'H63NWJ', false);
select obgeo.upsert_candidato('obgeoinfo', 'Dafiny Santos Farias', '07637992209', '4Y6W7Y', false);
select obgeo.upsert_candidato('obgeoinfo', 'Damares da Silva Cardoso', '10044886292', 'MLGTT9', false);
select obgeo.upsert_candidato('obgeoinfo', 'Daniela Santos Pereira', '08637472214', 'QIZLQE', false);
select obgeo.upsert_candidato('obgeoinfo', 'Daniel da Silva Cruz', '08581051286', '76IHEO', false);
select obgeo.upsert_candidato('obgeoinfo', 'Daniele Silva Tome', '08265806299', '987YBR', false);
select obgeo.upsert_candidato('obgeoinfo', 'Daniel Felipe Sousa Lima', '03861134241', '0CKF35', false);
select obgeo.upsert_candidato('obgeoinfo', 'Daniel Junior Nascimento da Silva', '09011476212', 'KXCM3T', false);
select obgeo.upsert_candidato('obgeoinfo', 'Daniel Matos Santos', '08934643250', 'JKM81T', false);
select obgeo.upsert_candidato('obgeoinfo', 'Daniel Santos Costa', '08391326381', 'RT9BFF', false);
select obgeo.upsert_candidato('obgeoinfo', 'Davi da Silva Durao', '05365942280', 'D0641X', false);
select obgeo.upsert_candidato('obgeoinfo', 'David Nascimento dos Santos', '09900070224', 'N1M0ND', false);
select obgeo.upsert_candidato('obgeoinfo', 'Davi Fagundes Tome', '05464264175', 'YSNB93', false);
select obgeo.upsert_candidato('obgeoinfo', 'Davi Silva de Oliveira', '04419451203', '8PQ9DR', false);
select obgeo.upsert_candidato('obgeoinfo', 'Davylla Vitoria Santos de Oliveira', '10712582223', '893QTO', false);
select obgeo.upsert_candidato('obgeoinfo', 'Debora Eduarda Costa Ribeiro', '09009776204', 'SFH21C', false);
select obgeo.upsert_candidato('obgeoinfo', 'Debora Evelin da Silva Porto', '07469648208', '6C606O', false);
select obgeo.upsert_candidato('obgeoinfo', 'Deisiany Gomes da Silva', '10134157281', 'SRNEG7', false);
select obgeo.upsert_candidato('obgeoinfo', 'Denise da Silva Borges', '62335275380', 'YLXC7O', false);
select obgeo.upsert_candidato('obgeoinfo', 'Deuzimar Barbosa Lemos', '08975589285', 'JGQ5MF', false);
select obgeo.upsert_candidato('obgeoinfo', 'Dheny Caroliny Siqueira Marques', '08570932235', '0GTSJ7', false);
select obgeo.upsert_candidato('obgeoinfo', 'Echily Gabriely da Cruz Carvalho', '03455849296', 'FYK1K1', false);
select obgeo.upsert_candidato('obgeoinfo', 'Edicleia Rocha de Souza', '09558162205', 'HNUR7O', false);
select obgeo.upsert_candidato('obgeoinfo', 'Edimilson dos Santos Silva', '10054799252', '7NPWKL', false);
select obgeo.upsert_candidato('obgeoinfo', 'Eduarda Americo Silva', '61856353303', 'HGBK81', false);
select obgeo.upsert_candidato('obgeoinfo', 'Eduarda Cristina Silva Andrade', '09396412244', '36XR0N', false);
select obgeo.upsert_candidato('obgeoinfo', 'Eduardo Borges da Mata', '10612358232', 'DWJEDR', false);
select obgeo.upsert_candidato('obgeoinfo', 'Eduardo Sousa Santos', '07664476267', 'KJADON', false);
select obgeo.upsert_candidato('obgeoinfo', 'Eduardo Valdivino Santos', '07211106220', 'C7F78G', false);
select obgeo.upsert_candidato('obgeoinfo', 'Eduardo Viana Batista', '10576580228', '6ZPQLP', false);
select obgeo.upsert_candidato('obgeoinfo', 'Elki Nascimento Castro', '08555811236', 'HIZZJ5', false);
select obgeo.upsert_candidato('obgeoinfo', 'Ellana Talyta Montelo Adriano', '03420792204', 'JZNBLD', false);
select obgeo.upsert_candidato('obgeoinfo', 'Eloa Lima Abreu', '09860772240', 'A7B9FQ', false);
select obgeo.upsert_candidato('obgeoinfo', 'Eloisa da Silva Oliveira', '05886943200', 'WFT95D', false);
select obgeo.upsert_candidato('obgeoinfo', 'Emannuelly Vitoria Coelho de Sousa', '09932557285', '80B9MC', false);
select obgeo.upsert_candidato('obgeoinfo', 'Emanuele Ferreira Silva', '04992337279', '2KBJTN', false);
select obgeo.upsert_candidato('obgeoinfo', 'Emanuelly Silva Gil', '09137070231', 'SYDIZB', false);
select obgeo.upsert_candidato('obgeoinfo', 'Emely Crystina de Souza Oliveira', '03705481240', '6SJN3C', false);
select obgeo.upsert_candidato('obgeoinfo', 'Emille Raissa Veloso da Silva', '09049059260', 'OHC8HA', false);
select obgeo.upsert_candidato('obgeoinfo', 'Emilly Vitoria Cardoso de Sousa', '09176868290', '29ACPF', false);
select obgeo.upsert_candidato('obgeoinfo', 'Emily da Silva Lima', '02333475269', '5G1L79', false);
select obgeo.upsert_candidato('obgeoinfo', 'Emily Gabriely Neves da Silva', '71010257226', '5VE0G8', false);
select obgeo.upsert_candidato('obgeoinfo', 'Emily dos Reis Sousa', '05422994299', 'TEI8DV', false);
select obgeo.upsert_candidato('obgeoinfo', 'Emilly Vitoria Carvalho dos Santos', '02976214247', 'KJ2Q2C', false);
select obgeo.upsert_candidato('obgeoinfo', 'Emily Vitoria Mesquita dos Santos', '09851779261', '5OBC72', false);
select obgeo.upsert_candidato('obgeoinfo', 'Emylle Santana de Lima Souza', '03352787280', '8RQRJM', false);
select obgeo.upsert_candidato('obgeoinfo', 'Erika da Silva Pereira', '70791249131', 'LWJPJ5', false);
select obgeo.upsert_candidato('obgeoinfo', 'Erik Santos Silvestre', '09087022212', 'UF39KF', false);
select obgeo.upsert_candidato('obgeoinfo', 'Estefany Sousa do Nascimento', '07122661270', '9O5ZCI', false);
select obgeo.upsert_candidato('obgeoinfo', 'Ester Juliana Prates da Silva', '09572634224', 'X6BAJI', false);
select obgeo.upsert_candidato('obgeoinfo', 'Esthefany Benicio Pereira da Silva', '08948362348', 'IV1U91', false);
select obgeo.upsert_candidato('obgeoinfo', 'Esther Oliveira Costa', '06316868278', 'V6UYE1', false);
select obgeo.upsert_candidato('obgeoinfo', 'Esther Rios da Silva', '07168626205', 'AUMQPP', false);
select obgeo.upsert_candidato('obgeoinfo', 'Evelyn Isadora Souza da Costa', '08326909297', 'TZ27T3', false);
select obgeo.upsert_candidato('obgeoinfo', 'Everton Rodrigues de Sousa', '09581573240', 'BY6UKR', false);
select obgeo.upsert_candidato('obgeoinfo', 'Evili Vitoria Marinho da Silva', '09039184208', 'N5KEG3', false);
select obgeo.upsert_candidato('obgeoinfo', 'Fabiane Tamyres Barbosa Mendes', '08796973269', 'FH20W2', false);
select obgeo.upsert_candidato('obgeoinfo', 'Fabianykarolyny Maria Francisca Sarah Moreira dos Santos', '09663830280', 'BZ9XP8', false);
select obgeo.upsert_candidato('obgeoinfo', 'Fabiely Rocha Moura', '63079101359', '4IBM39', false);
select obgeo.upsert_candidato('obgeoinfo', 'Feliphe dos Santos Tavares', '08664784264', 'PL2JOF', false);
select obgeo.upsert_candidato('obgeoinfo', 'Fernanda Helen Fernades de Sousa', '05554260250', 'OMLZ11', false);
select obgeo.upsert_candidato('obgeoinfo', 'Filipe da Silva dos Santos', '08669847205', 'WSC7ZO', false);
select obgeo.upsert_candidato('obgeoinfo', 'Flavia Pereira de Moraes', '06998032250', 'VJL0KH', false);
select obgeo.upsert_candidato('obgeoinfo', 'Franco Montiel da Silva dos Santos Filho', '09166664250', 'ONRK8D', false);
select obgeo.upsert_candidato('obgeoinfo', 'Gabriela de Almeida Aristides', '03550197284', '2HCTQ9', false);
select obgeo.upsert_candidato('obgeoinfo', 'Gabriela dos Santos Souza', '09153337247', '1174FL', false);
select obgeo.upsert_candidato('obgeoinfo', 'Gabriel Gomes Soares', '03274620270', '83HD20', false);
select obgeo.upsert_candidato('obgeoinfo', 'Gabriela Queiroz Glavao Ferreira', '03990228218', 'KA8PZA', false);
select obgeo.upsert_candidato('obgeoinfo', 'Gabriel Aquiles Cardoso Santos', '02819531202', 'PHBZW9', false);
select obgeo.upsert_candidato('obgeoinfo', 'Gabriel Gomes Soares', '03274620270', 'DPUA3N', false);
select obgeo.upsert_candidato('obgeoinfo', 'Gabriella Francisca Silva Neres', '10451816331', '5OCDLZ', false);
select obgeo.upsert_candidato('obgeoinfo', 'Gabriel Ribeiro Alves', '03647934224', 'IFFRGZ', false);
select obgeo.upsert_candidato('obgeoinfo', 'Gabriel Santos de Oliveira', '06423204543', 'BIKCQF', false);
select obgeo.upsert_candidato('obgeoinfo', 'Gabriely Vitoria Pereira Primavera', '10103253297', 'EWGEZO', false);
select obgeo.upsert_candidato('obgeoinfo', 'Gabryelle Pereira Mesquita', '09199784289', '7004M4', false);
select obgeo.upsert_candidato('obgeoinfo', 'Geovana Costa Nascimento', '05503091280', 'RHE19M', false);
select obgeo.upsert_candidato('obgeoinfo', 'Geyssiane Mendes Dutra', '09815586238', 'RKH36L', false);
select obgeo.upsert_candidato('obgeoinfo', 'Gilcirene Lainny Lisboa Costa', '05381930267', 'JSEQLS', false);
select obgeo.upsert_candidato('obgeoinfo', 'Gilderlan de Carvalho Moura dos Reis', '11080063293', 'VYFMTX', false);
select obgeo.upsert_candidato('obgeoinfo', 'Gilmar Silva Brum', '06692441200', 'W43ONF', false);
select obgeo.upsert_candidato('obgeoinfo', 'Girlane Mesquita Silva', '05952402240', 'GI5T8W', false);
select obgeo.upsert_candidato('obgeoinfo', 'Gizele dos Santos Oliveira', '10568015223', 'EGSVOS', false);
select obgeo.upsert_candidato('obgeoinfo', 'Glauber de Sousa Rocha Santos', '07419471290', 'LII73Y', false);
select obgeo.upsert_candidato('obgeoinfo', 'Glenda Pereira Ramalho', '10235253219', 'NPJS9Q', false);
select obgeo.upsert_candidato('obgeoinfo', 'Graziele Marques Portela', '04106761289', 'GS9HUJ', false);
select obgeo.upsert_candidato('obgeoinfo', 'Guilherme Araujo Sobrinho', '09183289267', 'VX5LO0', false);
select obgeo.upsert_candidato('obgeoinfo', 'Guilherme Silva Soares', '08638979240', 'E00XVY', false);
select obgeo.upsert_candidato('obgeoinfo', 'Guilherme Souza Farias', '07603787203', 'YWZ50H', false);
select obgeo.upsert_candidato('obgeoinfo', 'Guilherme Teles da Conceicao', '04272089200', '7UT7DD', false);
select obgeo.upsert_candidato('obgeoinfo', 'Gustavo Brito da Silva', '08929627200', 'I1XTUV', false);
select obgeo.upsert_candidato('obgeoinfo', 'Gustavo de Meires Cardoso', '04566486230', 'M41AP4', false);
select obgeo.upsert_candidato('obgeoinfo', 'Gustavo Franca de Araujo', '03990061259', 'F7O8K7', false);
select obgeo.upsert_candidato('obgeoinfo', 'Gyovana Oliveira dos Santos', '10588432229', '6K3X6Z', false);
select obgeo.upsert_candidato('obgeoinfo', 'Hadassa Vitoria Santos Brandao', '03499027208', 'UEY29H', false);
select obgeo.upsert_candidato('obgeoinfo', 'Hagata Geovana Parlandin da Silva', '07612023237', 'SJL0QV', false);
select obgeo.upsert_candidato('obgeoinfo', 'Havila Tavares de Sa', '09181834217', 'WVZIEK', false);
select obgeo.upsert_candidato('obgeoinfo', 'Helem Vitoria Freitas Costa', '09138981203', 'UOYZ1C', false);
select obgeo.upsert_candidato('obgeoinfo', 'Heloisa Maikelly Santos Costa', '10429029250', '3WTVFO', false);
select obgeo.upsert_candidato('obgeoinfo', 'Hemili Hayani Nunes dos Santos', '06471961235', '6N4Y9U', false);
select obgeo.upsert_candidato('obgeoinfo', 'Herick Jefrey Gomes Teles', '06944648210', 'QJH6Z7', false);
select obgeo.upsert_candidato('obgeoinfo', 'Hian Felipe da Cruz Silva', '06256590236', 'VEWIG8', false);
select obgeo.upsert_candidato('obgeoinfo', 'Hillary dos Reis Araujo', '09793248238', 'IZJHKV', false);
select obgeo.upsert_candidato('obgeoinfo', 'Huan Carlos de Lima Brito', '08638487290', '0J73P3', false);
select obgeo.upsert_candidato('obgeoinfo', 'Hywri Caetano de Lima', '05399810280', 'JMH85T', false);
select obgeo.upsert_candidato('obgeoinfo', 'Iago Amorim Vieira', '09328737230', 'GHEQUR', false);
select obgeo.upsert_candidato('obgeoinfo', 'Iara de Oliveira Martins', '09135737280', '6M4ZYA', false);
select obgeo.upsert_candidato('obgeoinfo', 'Iara de Oliveira Martins', '09135737280', 'UMZUPD', false);
select obgeo.upsert_candidato('obgeoinfo', 'Iasmyn Nascimento dos Santos', '08456199265', 'NORCA3', false);
select obgeo.upsert_candidato('obgeoinfo', 'Icaro Vinicius da Silva', '04926537206', 'I2NVKP', false);
select obgeo.upsert_candidato('obgeoinfo', 'Iraina Barbosa', null, 'RY9SE3', false);
select obgeo.upsert_candidato('obgeoinfo', 'Isabela Almeida de Oliveira', '07314991235', 'SZB7IB', false);
select obgeo.upsert_candidato('obgeoinfo', 'Isabela Carolina dos Santos Taveira', '04420182237', 'GP5KG9', false);
select obgeo.upsert_candidato('obgeoinfo', 'Isabela Nery Batista', '04758605270', 'Q2IAMA', false);
select obgeo.upsert_candidato('obgeoinfo', 'Isabela Schimite de Almeida', '04746718288', 'CXYIEY', false);
select obgeo.upsert_candidato('obgeoinfo', 'Isabel Cristiny de Oliveira Silva', '09087039298', 'D8RAHD', false);
select obgeo.upsert_candidato('obgeoinfo', 'Isabella Cristina da Silva Costa', '06322718258', '9SGY0K', false);
select obgeo.upsert_candidato('obgeoinfo', 'Isabella Vitoria de Oliveira Marques', '05475494231', 'RIJQQZ', false);
select obgeo.upsert_candidato('obgeoinfo', 'Isabelly Kristiny Furtunato Santos', '08651854250', '9TZFZQ', false);
select obgeo.upsert_candidato('obgeoinfo', 'Isabelly Silva', '70827112203', 'ZQHTTX', false);
select obgeo.upsert_candidato('obgeoinfo', 'Isadora Santos Sousa', '09762609212', 'ZNUVA3', false);
select obgeo.upsert_candidato('obgeoinfo', 'Isaque Felipe Soares Rodrigues', '08436358279', '3I0TVQ', false);
select obgeo.upsert_candidato('obgeoinfo', 'Italo da Silva Candeira', '09140033210', '6WFA02', false);
select obgeo.upsert_candidato('obgeoinfo', 'Italo Rafael Santos Nascimento', '03200121238', 'PBLICU', false);
select obgeo.upsert_candidato('obgeoinfo', 'Ivonete da Silva Mesquita', '11610084381', '66R92A', false);
select obgeo.upsert_candidato('obgeoinfo', 'Izabela Fontinelle Menez', '02142613284', '9UA8RO', false);
select obgeo.upsert_candidato('obgeoinfo', 'Izadora Cardoso Peixoto', '03210749205', '054EMO', false);
select obgeo.upsert_candidato('obgeoinfo', 'Jackeline da Silva Goncalves', '62388219302', 'S8N82V', false);
select obgeo.upsert_candidato('obgeoinfo', 'Jamile Tatilla Paraes dos Santos', '02478135248', '4CNFSO', false);
select obgeo.upsert_candidato('obgeoinfo', 'Jamilly Vitoria Cardoso de Souza', '04977493273', '0LEADS', false);
select obgeo.upsert_candidato('obgeoinfo', 'Jaqueline Alves Feitosa', '09462903263', 'EMK3MT', false);
select obgeo.upsert_candidato('obgeoinfo', 'Jardel Felipe do Carmo Ferraz', '08196367201', '5JQ17X', false);
select obgeo.upsert_candidato('obgeoinfo', 'Jefferson Silva Ferreira Junior', '07496534269', '7TYYDJ', false);
select obgeo.upsert_candidato('obgeoinfo', 'Jenifer Ferrucio Sobreiro Pimentel', '05123344209', 'MKWGOX', false);
select obgeo.upsert_candidato('obgeoinfo', 'Jenifer Lima de Sousa', '02211238220', '721IUE', false);
select obgeo.upsert_candidato('obgeoinfo', 'Jhonata Gabriel Pinheiro Mota', '03832749233', 'ODUO10', false);
select obgeo.upsert_candidato('obgeoinfo', 'Jhonatan Henrique Pinheiro Leal', '06852776239', '2TW2UV', false);
select obgeo.upsert_candidato('obgeoinfo', 'Jhullia Ketlhen Sobreiro Viana', '03851329210', 'DE5EEY', false);
select obgeo.upsert_candidato('obgeoinfo', 'Joao Arthur Marques Guedes', '06936967299', 'RQQHW3', false);
select obgeo.upsert_candidato('obgeoinfo', 'Joao Carlos da Silva', '08776976203', 'P7XIV4', false);
select obgeo.upsert_candidato('obgeoinfo', 'Joao Emanuel Alves da Silva', '09465708259', 'W75YUX', false);
select obgeo.upsert_candidato('obgeoinfo', 'Joao Emanuel Santana da Conceicao da Silva', '08652222312', '89VHIO', false);
select obgeo.upsert_candidato('obgeoinfo', 'Joao Guilherme Gomes Santos', '87219980272', '1EZ3BN', false);
select obgeo.upsert_candidato('obgeoinfo', 'Joao Guilherme Oliveira Ribeiro', '04609805219', '7BYGKA', false);
select obgeo.upsert_candidato('obgeoinfo', 'Joao Paulo Cardoso da Silva', '71597975150', 'TK64A5', false);
select obgeo.upsert_candidato('obgeoinfo', 'Joao Paulo Sousa Pontes', '05142688244', 'P92Z85', false);
select obgeo.upsert_candidato('obgeoinfo', 'Joao Paulo Rodrigues Pires', '09116325222', 'VJIOW1', false);
select obgeo.upsert_candidato('obgeoinfo', 'Joao Paulo Rodrigues Pires', '09116325222', '7DFJ3F', false);
select obgeo.upsert_candidato('obgeoinfo', 'Joao Paulo Santos Silva', '09115399214', 'NOGDV9', false);
select obgeo.upsert_candidato('obgeoinfo', 'Joao Victor Ferreira dos Santos', '11016642318', '4BTFZ8', false);
select obgeo.upsert_candidato('obgeoinfo', 'Joaquim Batista Dias', '06377410212', 'CJBDIG', false);
select obgeo.upsert_candidato('obgeoinfo', 'Jorlana Victoria Amaral Sousa', '07897351211', '04OX0H', false);
select obgeo.upsert_candidato('obgeoinfo', 'Jose Gustavo Ribeiro da Silva', '09497473273', 'GSL6LS', false);
select obgeo.upsert_candidato('obgeoinfo', 'Jose Vitor da Silva Neves', '05381909225', 'HDUTL1', false);
select obgeo.upsert_candidato('obgeoinfo', 'Josielly Amancia Oliveira', '03818465207', 'JN8EXC', false);
select obgeo.upsert_candidato('obgeoinfo', 'Josue dos Santos Silva', '10130660221', 'F4ZRF0', false);
select obgeo.upsert_candidato('obgeoinfo', 'Juan Robert Macedo Dias', '03553297271', 'VEQYP7', false);
select obgeo.upsert_candidato('obgeoinfo', 'Julia Augusto de Sousa', '09221809110', 'PDQSMF', false);
select obgeo.upsert_candidato('obgeoinfo', 'Julia Barros dos Reis', '05546255200', '56WIFH', false);
select obgeo.upsert_candidato('obgeoinfo', 'Julia Bezerra de Sousa', '09830054276', 'OJQH2C', false);
select obgeo.upsert_candidato('obgeoinfo', 'Juliana Souza Cantanhede', '08844010224', 'NSWDQN', false);
select obgeo.upsert_candidato('obgeoinfo', 'Julia Vitoria Sousa Alves', '08791037280', 'VBL3YH', false);
select obgeo.upsert_candidato('obgeoinfo', 'Kaila Lohara Neres Ribeiro', '09498165238', 'RW92I3', false);
select obgeo.upsert_candidato('obgeoinfo', 'Kalebe Nunes Leite', '09451679200', 'YCTTFY', false);
select obgeo.upsert_candidato('obgeoinfo', 'Kaleb Sobreiro Viana da Silva', '03851321235', 'WZCBER', false);
select obgeo.upsert_candidato('obgeoinfo', 'Kallyta Yasmim Sales', '05446668286', 'ORUCFC', false);
select obgeo.upsert_candidato('obgeoinfo', 'Kamilly Goncalves de Sousa', '10158017226', 'LYHE3Z', false);
select obgeo.upsert_candidato('obgeoinfo', 'Kamilly Victoria Lima Araujo', '08758137203', 'DOQNMS', false);
select obgeo.upsert_candidato('obgeoinfo', 'Kamily Vitoria Alves de Souza', '07496493210', 'TEACIW', false);
select obgeo.upsert_candidato('obgeoinfo', 'Kananda Jorge de Souza', '10067069258', 'UMYR9J', false);
select obgeo.upsert_candidato('obgeoinfo', 'Kananda Luane Almeida Silva', '05154659171', 'ABPVPL', false);
select obgeo.upsert_candidato('obgeoinfo', 'Karina Almeida de Sousa', '09764680267', 'K4AAGM', false);
select obgeo.upsert_candidato('obgeoinfo', 'Karine Vitoria Silva Batista', '07405470203', 'CDOSOT', false);
select obgeo.upsert_candidato('obgeoinfo', 'Kariny da Rocha Freitas', '06214503246', '64JOEE', false);
select obgeo.upsert_candidato('obgeoinfo', 'Karla Lima Rosa', '09087832214', 'FI16CF', false);
select obgeo.upsert_candidato('obgeoinfo', 'Karyna da Silva Araujo', '04207384286', 'W4WYAL', false);
select obgeo.upsert_candidato('obgeoinfo', 'Kassia Lima dos Santos', '10979846218', 'FOLTA4', false);
select obgeo.upsert_candidato('obgeoinfo', 'Kauanny Goncalves da Silva', '71578882117', '8OBIDQ', false);
select obgeo.upsert_candidato('obgeoinfo', 'Kauany Veronica Silva Sousa', '09295718275', '8A3KCX', false);
select obgeo.upsert_candidato('obgeoinfo', 'Kawan Feitosa da Silva', '04352658227', 'OZ7K03', false);
select obgeo.upsert_candidato('obgeoinfo', 'Kawanny Soares de Melo', '10619641240', 'KOMOKE', false);
select obgeo.upsert_candidato('obgeoinfo', 'Kawanny Victoria Batista dos Santos', '06991842230', 'F5NNA3', false);
select obgeo.upsert_candidato('obgeoinfo', 'Kayllon Teodoro Porto Delfino', '09027560285', '9X8XIE', false);
select obgeo.upsert_candidato('obgeoinfo', 'Kayo Fernandes Silva', '07686963217', 'PIDDQA', false);
select obgeo.upsert_candidato('obgeoinfo', 'Kayque Lima de Sa', '05424509258', 'V7AQLG', false);
select obgeo.upsert_candidato('obgeoinfo', 'Kelvyn Nathan Lima Nascimento', '07329550256', 'Z32IKG', false);
select obgeo.upsert_candidato('obgeoinfo', 'Kemely Crystina de Souza Oliveira', '03705472259', '7NFIX5', false);
select obgeo.upsert_candidato('obgeoinfo', 'Kemily Ferreira Paiva', '11899637362', '51FRUQ', false);
select obgeo.upsert_candidato('obgeoinfo', 'Kemyly Yasmym Rodrigues dos Santos', '07083644209', 'BXGPN9', false);
select obgeo.upsert_candidato('obgeoinfo', 'Kerryson Kaio Nascimento Silva', '09954616276', '7R94FO', false);
select obgeo.upsert_candidato('obgeoinfo', 'Kethellyn Beatriz Nunes Oliveira', '07048045221', 'OUC534', false);
select obgeo.upsert_candidato('obgeoinfo', 'Ketley Karollyne Soares Costa', '08627623244', 'FAD9M8', false);
select obgeo.upsert_candidato('obgeoinfo', 'Kevylly Samara Cunha Borges', '04517496260', 'H5IJBV', false);
select obgeo.upsert_candidato('obgeoinfo', 'Kiara Vitoria Holanda da Silva', '09560344200', 'X2D1QB', false);
select obgeo.upsert_candidato('obgeoinfo', 'Krisna Karla Alves Mendes', '07474507226', 'GEB10O', false);
select obgeo.upsert_candidato('obgeoinfo', 'Lais de Almeida da Silva', '09572373242', 'CUV3PL', false);
select obgeo.upsert_candidato('obgeoinfo', 'Lana Rafaely Alves de Sousa', '10591794233', 'AXEKHQ', false);
select obgeo.upsert_candidato('obgeoinfo', 'Lara Camargos Pires', '03818792240', 'LC7MPN', false);
select obgeo.upsert_candidato('obgeoinfo', 'Lara Gabriela dos Santos Silva', '05619616207', '3W8P5L', false);
select obgeo.upsert_candidato('obgeoinfo', 'Lara Gabryelle de Oliveira Santos', '61929973306', 'QYLHPT', false);
select obgeo.upsert_candidato('obgeoinfo', 'Larissa Evely Silva Cezar', '07406510217', 'JESW6U', false);
select obgeo.upsert_candidato('obgeoinfo', 'Larissa Keury Santos do Nascimento', '08159824297', '0GWJ78', false);
select obgeo.upsert_candidato('obgeoinfo', 'Layan Brheno Lima Freitas', '07132845284', 'P4RZD7', false);
select obgeo.upsert_candidato('obgeoinfo', 'Layla Luanne Cantanhede Sousa', '07581631346', 'XA9J76', false);
select obgeo.upsert_candidato('obgeoinfo', 'Lays Gabriele Assencao de Franca', '09401439257', 'BG3CSV', false);
select obgeo.upsert_candidato('obgeoinfo', 'Leandro Rodrigues Carvalhedo', '07091824229', 'WXRBFP', false);
select obgeo.upsert_candidato('obgeoinfo', 'Leia Rocha de Souza', '09558148202', 'RMR8QR', false);
select obgeo.upsert_candidato('obgeoinfo', 'Lethicya Pereira Alves', '04238705211', 'DBT7C7', false);
select obgeo.upsert_candidato('obgeoinfo', 'Leticia de Souza Silva', '10131584235', 'Z1JYRE', false);
select obgeo.upsert_candidato('obgeoinfo', 'Leticia Peixoto da Silva', '05524893289', 'SZ0JN2', false);
select obgeo.upsert_candidato('obgeoinfo', 'Leticia Ribeiro Santos', '07499277208', 'N5X0HE', false);
select obgeo.upsert_candidato('obgeoinfo', 'Leticya Parreira Martins', '02116463262', 'BLM4D1', false);
select obgeo.upsert_candidato('obgeoinfo', 'Lidia Bezerra da Silva', '09776946232', '955EV3', false);
select obgeo.upsert_candidato('obgeoinfo', 'Ligia Francisca Prazeres da Silva', '08950530201', '5DSUS6', false);
select obgeo.upsert_candidato('obgeoinfo', 'Lislany de Araujo Silva', '05381948204', '254CNV', false);
select obgeo.upsert_candidato('obgeoinfo', 'Livian Carolinne Mateus de Souza', '06578832203', 'MRNQKG', false);
select obgeo.upsert_candidato('obgeoinfo', 'Lorena Sayuri Ikeda', '09426725261', '6FXXI2', false);
select obgeo.upsert_candidato('obgeoinfo', 'Lorrany Costa da Silva', '04964014240', 'W5GGS0', false);
select obgeo.upsert_candidato('obgeoinfo', 'Luan Ricardo Lima', '10002476274', 'DMJJKD', false);
select obgeo.upsert_candidato('obgeoinfo', 'Lucas Barros da Silva', '07760320205', 'WBENGE', false);
select obgeo.upsert_candidato('obgeoinfo', 'Lucas Leandro Silva Gomes', '09035495225', 'EUNIVS', false);
select obgeo.upsert_candidato('obgeoinfo', 'Luciano Nascimento dos Santos', '10147986206', '27AWD0', false);
select obgeo.upsert_candidato('obgeoinfo', 'Luis Felipe Alves Dealmeida', '06261794243', '7IZ1A5', false);
select obgeo.upsert_candidato('obgeoinfo', 'Luis Felipe do Carmo Teixeira', '09090542230', '4E92TD', false);
select obgeo.upsert_candidato('obgeoinfo', 'Luis Felipe do Carmo Teixeira', '09090542230', '7EKQWP', false);
select obgeo.upsert_candidato('obgeoinfo', 'Luis Gabriel Sobrinho de Sousa', '63687595340', 'FOEMP1', false);
select obgeo.upsert_candidato('obgeoinfo', 'Luis Henrique Santos Machado', '10057860203', 'VYB64T', false);
select obgeo.upsert_candidato('obgeoinfo', 'Luiz Andre Silva Costa', '10034406220', '5MTKED', false);
select obgeo.upsert_candidato('obgeoinfo', 'Luiz Felipe Santos Arruda', '08963301257', 'X9EXZJ', false);
select obgeo.upsert_candidato('obgeoinfo', 'Luiz Fernando Pinheiro Veloso', '08640550212', 'OD7ER6', false);
select obgeo.upsert_candidato('obgeoinfo', 'Luiz Gustavo da Silva Tome', '08315101293', 'PYMIIZ', false);
select obgeo.upsert_candidato('obgeoinfo', 'Madhielle da Silva Dantas', '62066204331', 'Y1F02E', false);
select obgeo.upsert_candidato('obgeoinfo', 'Maiara Rodrigues Pimentel', '07389980281', '6IIK3C', false);
select obgeo.upsert_candidato('obgeoinfo', 'Manoela de Almeida Zulpo', '08204169248', '3WZ1T8', false);
select obgeo.upsert_candidato('obgeoinfo', 'Marcos Antonio Queiroz de Oliveira', '08492485230', 'EJ2E2E', false);
select obgeo.upsert_candidato('obgeoinfo', 'Marcos Elias Rodrigues de Freitas', '10518160254', 'BUBXUY', false);
select obgeo.upsert_candidato('obgeoinfo', 'Marcos Vinicius da Silva Souza', '08960490270', 'R9S6QQ', false);
select obgeo.upsert_candidato('obgeoinfo', 'Marcos Vinycius Castro Alves', '04923676124', '8B2E7A', false);
select obgeo.upsert_candidato('obgeoinfo', 'Maressa Lawany dos Santos de Matos', '08787586231', 'GD5S7M', false);
select obgeo.upsert_candidato('obgeoinfo', 'Maria Clara da Silva Roepke', '09003396248', 'TK27JX', false);
select obgeo.upsert_candidato('obgeoinfo', 'Maria Eduarda Borges Morais', '10058876243', 'WETV14', false);
select obgeo.upsert_candidato('obgeoinfo', 'Maria Eduarda Brandao da Silva', '07356194252', 'MG7S6Y', false);
select obgeo.upsert_candidato('obgeoinfo', 'Maria Eduarda Freitas Cunha', '09202931232', '1VU4C7', false);
select obgeo.upsert_candidato('obgeoinfo', 'Maria Eduarda Leandro Ferreira', '07029145259', 'YW0FMM', false);
select obgeo.upsert_candidato('obgeoinfo', 'Maria Eduarda Lopes Gomes', '05350657283', 'MG7LJP', false);
select obgeo.upsert_candidato('obgeoinfo', 'Maria Eduarda Martins Negri', '09175986280', 'EV61UL', false);
select obgeo.upsert_candidato('obgeoinfo', 'Maria Eduarda Pereira de Moura', '09321807284', 'AC0VWP', false);
select obgeo.upsert_candidato('obgeoinfo', 'Maria Eduarda Torres Nava', '09726316235', 'ZXRPWI', false);
select obgeo.upsert_candidato('obgeoinfo', 'Maria Fernanda Araujo da Silva', '62994798336', '5X4YOQ', false);
select obgeo.upsert_candidato('obgeoinfo', 'Maria Fernanda dos Santos Alencar', '07456014213', '8V8DXB', false);
select obgeo.upsert_candidato('obgeoinfo', 'Maria Isabela Carneiro da Silva', '07726812281', 'UO7THZ', false);
select obgeo.upsert_candidato('obgeoinfo', 'Maria Joana Rocha Silva', '09900003209', '8XYV1L', false);
select obgeo.upsert_candidato('obgeoinfo', 'Maria Julia Silva Santos', '09812205250', 'JWBJDJ', false);
select obgeo.upsert_candidato('obgeoinfo', 'Maria Laura Vale Braz', '11906876150', 'V8KZA4', false);
select obgeo.upsert_candidato('obgeoinfo', 'Mariane Alves de Sousa', '10136678246', '23OORI', false);
select obgeo.upsert_candidato('obgeoinfo', 'Mariany Souza Rodrigues', '10129305219', 'DC4996', false);
select obgeo.upsert_candidato('obgeoinfo', 'Maria Vitoria Alves Ribeiro', '09650496203', 'ICY5TD', false);
select obgeo.upsert_candidato('obgeoinfo', 'Maria Vitoria da Silva Costa', '08057685212', '2R6EJR', false);
select obgeo.upsert_candidato('obgeoinfo', 'Marielly Rocha Fernandes', '05247359216', 'GAY4NE', false);
select obgeo.upsert_candidato('obgeoinfo', 'Mariely Candido Tavares', '09564138205', 'UG0DOC', false);
select obgeo.upsert_candidato('obgeoinfo', 'Mario Joaquim Jardim Ramallho', '08216680210', 'LDOF8J', false);
select obgeo.upsert_candidato('obgeoinfo', 'Maryana Soares Dairel', '08065244211', 'FKZEHP', false);
select obgeo.upsert_candidato('obgeoinfo', 'Mateus Lopes Araujo', '08262333250', 'TN791Y', false);
select obgeo.upsert_candidato('obgeoinfo', 'Matheus Felipe Dolla Ribas', '07124870267', 'VLIQOH', false);
select obgeo.upsert_candidato('obgeoinfo', 'Matheus Makys Oliveira', '07489605202', '71LV8R', false);
select obgeo.upsert_candidato('obgeoinfo', 'Max Henrik Rodrigues Pimentel', '07390034297', 'YP1D32', false);
select obgeo.upsert_candidato('obgeoinfo', 'Mayebhy Aparecida Nunes dos Anjos', '09009065294', '5OBDBJ', false);
select obgeo.upsert_candidato('obgeoinfo', 'Maylon Natividade da Silva', '07948904581', 'B6J1ZI', false);
select obgeo.upsert_candidato('obgeoinfo', 'Maysa Fernandes da Cruz', '09841354217', 'VLTGMU', false);
select obgeo.upsert_candidato('obgeoinfo', 'Miguel de Souza Sobrinho', '09666763273', '8JAA1T', false);
select obgeo.upsert_candidato('obgeoinfo', 'Mikaelly da Silva Fernandes', '09972912221', 'CTFR9X', false);
select obgeo.upsert_candidato('obgeoinfo', 'Mikelany Alves Goncalves', '09037516238', '75T3HD', false);
select obgeo.upsert_candidato('obgeoinfo', 'Mikelsom Sirqueira dos Santos', '07283260277', 'O114R6', false);
select obgeo.upsert_candidato('obgeoinfo', 'Milena Silva de Melo', '07566276212', '50PPN4', false);
select obgeo.upsert_candidato('obgeoinfo', 'Miqueias Andrade Jardim', '08812450202', 'K2VZOB', false);
select obgeo.upsert_candidato('obgeoinfo', 'Mirely Sousa Carvalho', '10583110266', 'KEZI3M', false);
select obgeo.upsert_candidato('obgeoinfo', 'Murylo Henrique Borges Abranches', '07276068242', 'RT2HLM', false);
select obgeo.upsert_candidato('obgeoinfo', 'Myckaely Crystine Gomes Pereira', '03305854286', 'DGHC00', false);
select obgeo.upsert_candidato('obgeoinfo', 'Naara Gabryela Souza Pereira', '09243697285', 'GWE75M', false);
select obgeo.upsert_candidato('obgeoinfo', 'Nadia Noemi Soares da Silva', '03818794294', 'MXWZEM', false);
select obgeo.upsert_candidato('obgeoinfo', 'Naiany Mendes da Silva', '06525365228', 'SLBFHP', false);
select obgeo.upsert_candidato('obgeoinfo', 'Nara Mel Silva Torres', '10024043206', 'K5JE72', false);
select obgeo.upsert_candidato('obgeoinfo', 'Nara Moreira da Rocha', '09158659200', 'XTOJHF', false);
select obgeo.upsert_candidato('obgeoinfo', 'Natacha Hilario da Silva', '07102474270', '8UNPQ4', false);
select obgeo.upsert_candidato('obgeoinfo', 'Nathaly Gabriely Fernandes Garros', '08026743210', 'OTZ64K', false);
select obgeo.upsert_candidato('obgeoinfo', 'Nathaly Yasmin Silva Negrao', '07138485298', '3GBP95', false);
select obgeo.upsert_candidato('obgeoinfo', 'Naylane Vitoria Teles Soares', '08073781271', 'PM76CM', false);
select obgeo.upsert_candidato('obgeoinfo', 'Nicole Alves da Silva', '08360912211', 'QANTQC', false);
select obgeo.upsert_candidato('obgeoinfo', 'Nicole Cauany da Costa dos Santos', '10135282209', 'CQSG5D', false);
select obgeo.upsert_candidato('obgeoinfo', 'Nicole Feitosa Galvao Ferreira', '03849966208', 'GK7U4N', false);
select obgeo.upsert_candidato('obgeoinfo', 'Nicole Ferreira Oliveira', '10270048227', '0K93JA', false);
select obgeo.upsert_candidato('obgeoinfo', 'Olmiro Rodrigues de Souza Neto', '07194662108', '6JDTWF', false);
select obgeo.upsert_candidato('obgeoinfo', 'Osvaldo Braghini Neto', '02311084275', 'OZ9QOH', false);
select obgeo.upsert_candidato('obgeoinfo', 'Pablo Kayque da Cruz Fonseca', '07380872206', 'AKDS9J', false);
select obgeo.upsert_candidato('obgeoinfo', 'Pablo Soares Araujo', '09359160245', 'PP01MH', false);
select obgeo.upsert_candidato('obgeoinfo', 'Pamela Gomes da Silva', '10003515214', 'PRGD0E', false);
select obgeo.upsert_candidato('obgeoinfo', 'Pamella Ingridy Morais Moura', '10137729200', 'GT4H33', false);
select obgeo.upsert_candidato('obgeoinfo', 'Paulo Emanuel Araujo Correa da Silva', '02673988246', 'DU2PED', false);
select obgeo.upsert_candidato('obgeoinfo', 'Paulo Henrique Cabral de Amorim', '09878941299', 'YFBUS4', false);
select obgeo.upsert_candidato('obgeoinfo', 'Pedro Duraes Soares Macario', '04020008205', '5FVWCK', false);
select obgeo.upsert_candidato('obgeoinfo', 'Pedro Henrique Cruz da Silva', '08508831218', '2SVLRP', false);
select obgeo.upsert_candidato('obgeoinfo', 'Pedro Lucas Dias Milani', '06935227208', 'JRRKZG', false);
select obgeo.upsert_candidato('obgeoinfo', 'Pedro Soares Cabral', '04616422206', 'RNTGTZ', false);
select obgeo.upsert_candidato('obgeoinfo', 'Rafael Alexandre da Silva', '05758611263', '9YHRZE', false);
select obgeo.upsert_candidato('obgeoinfo', 'Rafael da Silva Santos', '06423228213', 'LD4VM4', false);
select obgeo.upsert_candidato('obgeoinfo', 'Rafael de Souza Barbosa', '70492221278', 'DQZ13T', false);
select obgeo.upsert_candidato('obgeoinfo', 'Rafael Nicolas Sobreiro de Andrade', '09536881276', 'DPITKQ', false);
select obgeo.upsert_candidato('obgeoinfo', 'Raissa de Almeida Lima', '03849962210', 'SPYM2P', false);
select obgeo.upsert_candidato('obgeoinfo', 'Raniely Viana da Silva', '09488865288', 'Q2SBQ3', false);
select obgeo.upsert_candidato('obgeoinfo', 'Ranny Kelly da Silva Sousa', '09723981203', 'BVEDIE', false);
select obgeo.upsert_candidato('obgeoinfo', 'Raquelma Lima Caldas', '10166189219', '4HVFLR', false);
select obgeo.upsert_candidato('obgeoinfo', 'Raquel Rodrigues Silva Nascimento', '08994499210', 'F07SYC', false);
select obgeo.upsert_candidato('obgeoinfo', 'Raylane Santina Leite', '08752515281', 'KPLCI5', false);
select obgeo.upsert_candidato('obgeoinfo', 'Rayssa Ferreira de Lima', '71235367207', 'UJIUDV', false);
select obgeo.upsert_candidato('obgeoinfo', 'Rayssa Rocha dos Santos', '08944519285', 'ZS62BR', false);
select obgeo.upsert_candidato('obgeoinfo', 'Rebeca Ribeiro Dias', '10436857235', 'UNNFC0', false);
select obgeo.upsert_candidato('obgeoinfo', 'Rebeca Santos Septimio', '09154765250', 'MUZZNQ', false);
select obgeo.upsert_candidato('obgeoinfo', 'Rebeca Teixeira Andrade', '04833811286', 'THDDKE', false);
select obgeo.upsert_candidato('obgeoinfo', 'Rebecca Vytoria Nascimento dos Santos', '08765696298', 'PKZODG', false);
select obgeo.upsert_candidato('obgeoinfo', 'Rebeka da Silva Rego', '09119938276', '2EV0K0', false);
select obgeo.upsert_candidato('obgeoinfo', 'Renato Santina Leite', '08690741216', 'N35G5W', false);
select obgeo.upsert_candidato('obgeoinfo', 'Rhavylla Krystinna Sousa Mendes', '55289924272', 'PUQ9JJ', false);
select obgeo.upsert_candidato('obgeoinfo', 'Rita Kaline Alves da Silva', '03850034208', 'LMLVNV', false);
select obgeo.upsert_candidato('obgeoinfo', 'Rosekely Rodrigues Miranda', '07370658260', 'B7307T', false);
select obgeo.upsert_candidato('obgeoinfo', 'Rosyane Porto da Silva', '70495444260', 'LRQXYL', false);
select obgeo.upsert_candidato('obgeoinfo', 'Ruan Rocha de Lima', '03825517292', '2EE4JC', false);
select obgeo.upsert_candidato('obgeoinfo', 'Ruthyely Paola Gomes da Silva', '02365325297', 'EELL4X', false);
select obgeo.upsert_candidato('obgeoinfo', 'Ryan Batista Goncalves', '10065331257', 'LSBU5L', false);
select obgeo.upsert_candidato('obgeoinfo', 'Ryan Levi Neres Arruda', '09136732265', 'Y9IFU8', false);
select obgeo.upsert_candidato('obgeoinfo', 'Samara Bezerra dos Santos Sousa', '10516669290', 'LWHXTM', false);
select obgeo.upsert_candidato('obgeoinfo', 'Samilla Milena Santos da Silva', '08624814227', 'BKZZY8', false);
select obgeo.upsert_candidato('obgeoinfo', 'Samuel Etoo Assuncao de Carvalho', '70646668200', 'B3QVKE', false);
select obgeo.upsert_candidato('obgeoinfo', 'Samylla Vitoria Matos Barbosa', '09012749255', 'S8K2XY', false);
select obgeo.upsert_candidato('obgeoinfo', 'Sangela Cristine Castro Santos', '61164576305', '3NTMKK', false);
select obgeo.upsert_candidato('obgeoinfo', 'Sarah Kalliery Pessoa Silva', '09667400255', '0OT0RD', false);
select obgeo.upsert_candidato('obgeoinfo', 'Sarah Victoria Silva Adorno', '04215527279', 'Y9YV7C', false);
select obgeo.upsert_candidato('obgeoinfo', 'Sara Sangella Leite Cabral', '18596883738', 'LD1T7J', false);
select obgeo.upsert_candidato('obgeoinfo', 'Sayure Lorrane Alves Damasceno', '10875269222', '16VTGN', false);
select obgeo.upsert_candidato('obgeoinfo', 'Shayla Sanyele Alves da Silva', '07507920275', 'FZXQPI', false);
select obgeo.upsert_candidato('obgeoinfo', 'Sillas Fernandes Castro Santos', '61164602322', 'P17ACP', false);
select obgeo.upsert_candidato('obgeoinfo', 'Sophia Sousa Silva', '08792419267', 'IO08GF', false);
select obgeo.upsert_candidato('obgeoinfo', 'Stephany Eloa Gomes Pereira', '05545314296', 'QVUL76', false);
select obgeo.upsert_candidato('obgeoinfo', 'Stherfany Batista Morais', '06318855289', 'H6R3Z5', false);
select obgeo.upsert_candidato('obgeoinfo', 'Taina Cabral da Conceicao', '09051697279', 'MMXTHF', false);
select obgeo.upsert_candidato('obgeoinfo', 'Tais Silva Mota', '10068536267', 'BIMFAZ', false);
select obgeo.upsert_candidato('obgeoinfo', 'Talysson Junior da Silva Parente', '09135770228', '8894V5', false);
select obgeo.upsert_candidato('obgeoinfo', 'Thaiohanny Alvares Martins', '06738175205', '9ZYZVQ', false);
select obgeo.upsert_candidato('obgeoinfo', 'Thais Fernanda Ferreira', '03457723265', 'EP74M4', false);
select obgeo.upsert_candidato('obgeoinfo', 'Thaissa Enaile de Sousa Martins', '08620532260', 'QVXXQM', false);
select obgeo.upsert_candidato('obgeoinfo', 'Thauany Viana Neves Silva', '05644053296', 'JPTTNQ', false);
select obgeo.upsert_candidato('obgeoinfo', 'Thaviny Raniely Feitosa Alves', '06270429293', 'EQPYEO', false);
select obgeo.upsert_candidato('obgeoinfo', 'Thawana dos Santos Silva', '09407828204', 'WQQS6L', false);
select obgeo.upsert_candidato('obgeoinfo', 'Thawane Michely da Silva Magalhaes', '04465481209', 'N6UH06', false);
select obgeo.upsert_candidato('obgeoinfo', 'Thaynara Oliveira da Silva', '09135668296', 'IV2U9E', false);
select obgeo.upsert_candidato('obgeoinfo', 'Thaynna do Nascimento de Sousa Borges', '11279954213', 'H9G3NN', false);
select obgeo.upsert_candidato('obgeoinfo', 'Thays Lohana Araujo Cabral', '02429112264', 'ROS7Y0', false);
select obgeo.upsert_candidato('obgeoinfo', 'Vanderlei Lima Lopes', '08575506242', 'J2VJHU', false);
select obgeo.upsert_candidato('obgeoinfo', 'Vhitoria Hiasmin Martins dos Santos', '09842930947', '89D5R2', false);
select obgeo.upsert_candidato('obgeoinfo', 'Vicktor Gabriel Nunes Silva', '09012902207', 'ZQKMPO', false);
select obgeo.upsert_candidato('obgeoinfo', 'Victor Gabriel Neres Lima', '03866969260', 'HCETE1', false);
select obgeo.upsert_candidato('obgeoinfo', 'Vinicius de Souza Silva', '09097696216', 'C2KG7A', false);
select obgeo.upsert_candidato('obgeoinfo', 'Vitoria Almeida Leal', '09428616206', 'YTC3XS', false);
select obgeo.upsert_candidato('obgeoinfo', 'Vitoria Brito Garcia', '07611938207', '1RT31V', false);
select obgeo.upsert_candidato('obgeoinfo', 'Vitoria Conceicao de Lima', '01386975230', 'TB5ODS', false);
select obgeo.upsert_candidato('obgeoinfo', 'Vitoria Kauany Ataides Oliveira', '05967875298', '0KTCYL', false);
select obgeo.upsert_candidato('obgeoinfo', 'Vitoria Pereira de Souza', '09714225248', 'KLBD26', false);
select obgeo.upsert_candidato('obgeoinfo', 'Vitoria Sulamita da Silva Dantas', '09080106216', 'DIM83R', false);
select obgeo.upsert_candidato('obgeoinfo', 'Wanderson Rocha Gomes', '10347459218', 'EQB3UP', false);
select obgeo.upsert_candidato('obgeoinfo', 'Wender Dhiogo Pereira dos Santos', '10155852213', 'C9BX6G', false);
select obgeo.upsert_candidato('obgeoinfo', 'Wenderson Kalebe Oliveira Eugenio', '70667271180', 'DIW4N8', false);
select obgeo.upsert_candidato('obgeoinfo', 'Wesley Francisco Araujo', '09866755207', 'Q7YAF1', false);
select obgeo.upsert_candidato('obgeoinfo', 'Weverton Caetano Souza', '09558516295', 'BPZ76L', false);
select obgeo.upsert_candidato('obgeoinfo', 'Willyane Costa Oliveira', '09883842210', '7CY7KA', false);
select obgeo.upsert_candidato('obgeoinfo', 'Yan Kaio Termozil da Silva Neres', '03148427211', '62MXDF', false);
select obgeo.upsert_candidato('obgeoinfo', 'Yasmim dos Santos Silva Pereira', '09798883284', 'RQN5FO', false);
select obgeo.upsert_candidato('obgeoinfo', 'Yasmim Lima dos Santos', '62129101380', 'SF0K7W', false);
select obgeo.upsert_candidato('obgeoinfo', 'Yasmim Rafalski Rocha', '02780687231', '6D4342', false);
select obgeo.upsert_candidato('obgeoinfo', 'Yasmin da Rocha Borges', '09174330250', '50607Y', false);
select obgeo.upsert_candidato('obgeoinfo', 'Yasmin da Silva Santos', '70468712135', 'U66RI5', false);
select obgeo.upsert_candidato('obgeoinfo', 'Yasmin Nunes Andrade', '07015306263', '06H6L4', false);
select obgeo.upsert_candidato('obgeoinfo', 'Yasmin Sousa de Melo', '07447344281', 'RMSL7A', false);
select obgeo.upsert_candidato('obgeoinfo', 'Yeseyla Marbelys Villca Severich', '71242858288', 'FR1CC3', false);
select obgeo.upsert_candidato('obgeoinfo', 'Yhasmim da Silva Mesquita', '11610116330', 'XX0LD7', false);
select obgeo.upsert_candidato('obgeoinfo', 'Ysabela Rodrigues da Silva', '07405059201', 'WJMN1F', false);
select obgeo.upsert_candidato('obgeoinfo', 'Yury da Silva de Souza', '03850280241', 'NYTPSL', false);

select obgeo.upsert_candidato(
  'obgeoinfo',
  'Dhenison Carlos Guimarães',
  '94958866272',
  '7NFIX578',
  true
);

-- Conferência
select count(*) as candidatos from obgeo.candidatos;
select count(*) as codigos from obgeo.codigos_acesso;
select public.consultar_prova('94958866272') as teste_busca;

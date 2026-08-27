-- Exemplos de importação manual (SQL Editor do projeto topodosaberrvs)
-- Não rode com dados de exemplo em produção. Troque pelos alunos reais.

-- 1) Um aluno da Geoinformação
-- select portal.upsert_candidato(
--   'obgeoinfo',
--   'Nome Completo',
--   '000.000.000-00',
--   'CODIGO',
--   null,
--   false
-- );

-- 2) Um aluno da ONC (o caminho do cartão é gerado pelo CPF)
-- select portal.upsert_candidato(
--   'onc',
--   'Nome Completo',
--   '000.000.000-00',
--   null,
--   null,
--   false
-- );

-- 3) Lote: cole várias linhas e processe
-- insert into portal.importacao (olimpiada_slug, nome, cpf, codigo) values
--   ('obgeoinfo', 'Nome Completo', '000.000.000-00', 'CODIGO'),
--   ('onc', 'Nome Completo', '000.000.000-00', null);
--
-- select * from portal.processar_importacao();
-- select id, nome, processado, erro from portal.importacao order by id desc limit 50;

-- 4) Testar a busca do site
-- select public.consultar_prova('000.000.000-00', 'obgeoinfo');
-- select public.consultar_prova('000.000.000-00', 'onc');

-- À exécuter UNE fois (si amrane.sql a déjà été exécuté). Sélectionner tout le texte avant « Run ».
create or replace function am_setcode(p_code text, p_new text) returns integer language sql security definer set search_path=public as $$
 with me as (select * from am_who(p_code,'{admin,dist}')),
 up as (update am_user u set h=sha256(convert_to(p_new,'UTF8')) from me where u.name=me.name and length(p_new) >= case when me.role='admin' then 8 else 4 end returning 1)
 select count(*)::int from up
$$;

-- Secours : si vous avez perdu le code du directeur, le remplacer directement (remplacer NOUVEAU-CODE-LONG) :
-- update am_user set h=sha256(convert_to('NOUVEAU-CODE-LONG','UTF8')) where role='admin';

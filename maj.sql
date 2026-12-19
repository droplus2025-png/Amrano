-- À exécuter UNE fois dans Supabase > SQL Editor (si amrane.sql a déjà été exécuté)
create or replace function am_setcode(p_code text, p_new text) returns void language plpgsql security definer set search_path=public as $$
declare u am_user := am_who(p_code,'{admin,dist}');
begin
 if length(p_new) < case when u.role='admin' then 8 else 4 end then raise exception 'Code trop court'; end if;
 update am_user set h=sha256(convert_to(p_new,'UTF8')) where name=u.name;
exception when unique_violation then raise exception 'Ce code est déjà utilisé';
end $$;

create or replace function am_user(p_code text, p_name text, p_role text, p_new text) returns void language plpgsql security definer set search_path=public as $$
declare v_name text := btrim(coalesce(p_name,''));
begin perform am_who(p_code,'{admin}');
 if v_name='' or length(v_name)>30 or lower(v_name) in ('contrôleur','controleur') then raise exception 'Nom invalide'; end if;
 if length(p_new)<4 or p_role<>'dist' then raise exception 'Code trop court'; end if;
 insert into am_user values(v_name,p_role,sha256(convert_to(p_new,'UTF8')));
exception when unique_violation then raise exception 'Nom ou code déjà utilisé';
end $$;

-- Secours : si vous avez perdu le code du directeur, le remplacer directement ici (remplacer NOUVEAU-CODE-LONG) :
-- update am_user set h=sha256(convert_to('NOUVEAU-CODE-LONG','UTF8')) where role='admin';

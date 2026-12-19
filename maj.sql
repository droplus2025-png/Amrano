-- À exécuter UNE fois dans Supabase > SQL Editor (si amrane.sql a déjà été exécuté)
-- Supprime d'abord les anciennes versions (leur type de retour peut différer), puis les recrée
drop function if exists am_setcode(text,text);
drop function if exists am_user(text,text,text,text);
drop function if exists am_pull(text);
drop function if exists am_push(text,jsonb);
drop function if exists am_edit(text,jsonb);
drop function if exists am_sit_set(text,date,text);
drop function if exists am_ver(text);

create function am_setcode(p_code text, p_new text) returns void language plpgsql security definer set search_path=public as $$
declare u am_user := am_who(p_code,'{admin,dist}'); mn int;
begin
 mn := case when u.role='admin' then 8 else 4 end;
 if length(p_new) < mn then raise exception 'Code trop court'; end if;
 update am_user set h=sha256(convert_to(p_new,'UTF8')) where name=u.name;
exception when unique_violation then raise exception 'Ce code est déjà utilisé';
end $$;

create function am_user(p_code text, p_name text, p_role text, p_new text) returns void language plpgsql security definer set search_path=public as $$
declare v_name text := btrim(coalesce(p_name,''));
begin perform am_who(p_code,'{admin}');
 if v_name='' or length(v_name)>30 or lower(v_name) in ('contrôleur','controleur') then raise exception 'Nom invalide'; end if;
 if length(p_new)<4 or p_role<>'dist' then raise exception 'Code trop court'; end if;
 insert into am_user values(v_name,p_role,sha256(convert_to(p_new,'UTF8')));
exception when unique_violation then raise exception 'Nom ou code déjà utilisé';
end $$;

-- Version 3 : aspirations + situation du contrôleur
create table if not exists am_sit(day date primary key, txt text not null default '');
alter table am_sit enable row level security;
create function am_pull(p_code text) returns jsonb language plpgsql security definer set search_path=public as $$
declare u am_user; begin
 -- sans code : contrôleur (lecture seule)
 if coalesce(p_code,'')='' then u.name:='Contrôleur'; u.role:='viewer'; else u:=am_who(p_code,'{admin,dist}'); end if;
 return jsonb_build_object('me', jsonb_build_object('name',u.name,'role',u.role), 'data', jsonb_build_object(
  'refs', coalesce((select jsonb_agg(d order by n) from am_ref),'[]'),
  'ops', coalesce((select jsonb_agg(d order by n) from am_op where not deleted),'[]'),
  'sit', coalesce((select jsonb_agg(jsonb_build_object('day',day,'txt',txt) order by day) from am_sit),'[]'),
  'users', case when u.role='admin' then coalesce((select jsonb_agg(jsonb_build_object('name',name,'role',role)) from am_user where role='dist'),'[]') else '[]'::jsonb end)); end $$;

create function am_push(p_code text, p_op jsonb) returns void language plpgsql security definer set search_path=public as $$
declare u am_user := am_who(p_code, '{admin,dist}'); begin
 if coalesce(p_op->>'type','') not in ('de','ch','di','as','ja') or coalesce((p_op->>'q')::numeric,-1)<0 or (p_op->>'type'<>'ja' and (p_op->>'q')::numeric=0) then raise exception 'Saisie invalide'; end if;
 if u.role='dist' and p_op->>'type' in ('de','ja') then raise exception 'Réservé au directeur'; end if;
 insert into am_op(id,d) values(p_op->>'id', p_op||jsonb_build_object('by',u.name)) on conflict do nothing; end $$;

create function am_edit(p_code text, p_op jsonb) returns void language plpgsql security definer set search_path=public as $$
begin perform am_who(p_code,'{admin}');
 if coalesce(p_op->>'type','') not in ('de','ch','di','as') or coalesce((p_op->>'q')::numeric,0)<=0 then raise exception 'Saisie invalide'; end if;
 update am_op set d=p_op where id=p_op->>'id'; end $$;

create function am_sit_set(p_code text, p_day date, p_txt text) returns void language plpgsql security definer set search_path=public as $$
begin perform am_who(p_code,'{admin}');
 if p_day is null or length(coalesce(p_txt,''))>4000 then raise exception 'Saisie invalide'; end if;
 insert into am_sit(day,txt) values(p_day,coalesce(p_txt,'')) on conflict (day) do update set txt=excluded.txt; end $$;

create function am_ver(p_code text) returns text language plpgsql security definer set search_path=public as $$
begin
 if coalesce(p_code,'')<>'' then perform am_who(p_code,'{admin,dist}'); end if;
 return (select coalesce(sum(hashtext(d::text)),0)||':'||count(*) from am_op where not deleted)||'/'
  ||(select coalesce(sum(hashtext(d::text)),0)||':'||count(*) from am_ref)||'/'
  ||(select coalesce(sum(hashtext(day::text||txt)),0) from am_sit)||'/'
  ||(select count(*) from am_user); end $$;

-- Secours : si vous avez perdu le code du directeur, le remplacer directement ici (remplacer NOUVEAU-CODE-LONG) :
-- update am_user set h=sha256(convert_to('NOUVEAU-CODE-LONG','UTF8')) where role='admin';

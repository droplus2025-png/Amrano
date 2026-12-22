-- Version 9 : à exécuter UNE fois dans Supabase > SQL Editor (après amrane.sql / maj.sql)
-- Sessions sécurisées, comptes (activer / désactiver / nouveau code), limitation des tentatives, réglages.
-- ATTENTION : après exécution, chaque utilisateur doit se reconnecter une fois avec son code.

alter table am_user add column if not exists active boolean not null default true;
alter table am_user add column if not exists last_login timestamptz;

create table if not exists am_cfg(k text primary key, v text not null);
insert into am_cfg values('idle_min','30'),('open_viewer','1') on conflict do nothing;
create table if not exists am_session(h bytea primary key, name text not null references am_user(name) on delete cascade on update cascade, created timestamptz not null default now());
create table if not exists am_fail(id bigserial primary key, at timestamptz not null default now(), ip text not null default '');
create index if not exists am_fail_at on am_fail(at);
-- Aucune politique : les tables ne sont lisibles que par les fonctions ci-dessous
alter table am_cfg enable row level security;
alter table am_session enable row level security;
alter table am_fail enable row level security;

-- Identification par jeton de session (le code secret n'est plus envoyé à chaque appel)
create or replace function am_who(p_code text, p_roles text[]) returns am_user language plpgsql security definer set search_path=public as $$
declare u am_user; begin
 select a.* into u from am_session s join am_user a on a.name=s.name
  where s.h=sha256(convert_to(coalesce(p_code,''),'UTF8')) and s.created>now()-interval '14 hours' and a.active;
 if u.name is null then raise exception 'Session expirée, reconnectez-vous' using errcode='PT401'; end if;
 if not u.role=any(p_roles) then raise exception 'Accès refusé' using errcode='PT403'; end if;
 return u; end $$;
revoke execute on function am_who(text,text[]) from public, anon, authenticated;

create or replace function am_login(p_code text) returns jsonb language plpgsql security definer set search_path=public as $$
declare u am_user; tok text; hd jsonb; v_ip text; n_ip int; n_all int; begin
 hd := coalesce(nullif(current_setting('request.headers',true),'')::jsonb,'{}'::jsonb);
 v_ip := coalesce(hd->>'cf-connecting-ip', split_part(coalesce(hd->>'x-forwarded-for',''),',',1), '');
 delete from am_fail where at<now()-interval '1 day';
 delete from am_session where created<now()-interval '14 hours';
 select count(*) into n_ip from am_fail where ip=v_ip and at>now()-interval '15 minutes';
 select count(*) into n_all from am_fail where at>now()-interval '15 minutes';
 if n_ip>=8 or n_all>=150 then return jsonb_build_object('err','locked'); end if;
 select * into u from am_user where h=sha256(convert_to(coalesce(p_code,''),'UTF8')) and active;
 if u.name is null then insert into am_fail(ip) values(v_ip); return jsonb_build_object('err','bad'); end if;
 delete from am_fail where ip=v_ip;
 tok := replace(gen_random_uuid()::text||gen_random_uuid()::text,'-','');
 insert into am_session(h,name) values(sha256(convert_to(tok,'UTF8')),u.name);
 update am_user set last_login=now() where name=u.name;
 return jsonb_build_object('tok',tok,'me',jsonb_build_object('name',u.name,'role',u.role)); end $$;

create or replace function am_logout(p_code text) returns void language plpgsql security definer set search_path=public as $$
begin delete from am_session where h=sha256(convert_to(coalesce(p_code,''),'UTF8')); end $$;

create or replace function am_pull(p_code text) returns jsonb language plpgsql security definer set search_path=public as $$
declare u am_user; begin
 if coalesce(p_code,'')='' then
  if coalesce((select v from am_cfg where k='open_viewer'),'1')<>'1' then raise exception 'Accès réservé : code obligatoire' using errcode='PT401'; end if;
  u.name:='Contrôleur'; u.role:='viewer';
 else u:=am_who(p_code,'{admin,dist,viewer}'); end if;
 return jsonb_build_object('me', jsonb_build_object('name',u.name,'role',u.role), 'data', jsonb_build_object(
  'refs', coalesce((select jsonb_agg(d order by n) from am_ref),'[]'),
  'ops', coalesce((select jsonb_agg(d order by n) from am_op where not deleted),'[]'),
  'sit', coalesce((select jsonb_agg(jsonb_build_object('day',day,'txt',txt) order by day) from am_sit),'[]'),
  'cfg', coalesce((select jsonb_object_agg(k,v) from am_cfg),'{}'),
  'users', case when u.role='admin' then coalesce((select jsonb_agg(jsonb_build_object('name',name,'role',role,'active',active,'last',last_login) order by role,name) from am_user where role<>'admin'),'[]') else '[]'::jsonb end)); end $$;

create or replace function am_ver(p_code text) returns text language plpgsql security definer set search_path=public as $$
begin
 if coalesce(p_code,'')<>'' then perform am_who(p_code,'{admin,dist,viewer}');
 elsif coalesce((select v from am_cfg where k='open_viewer'),'1')<>'1' then raise exception 'Accès réservé : code obligatoire' using errcode='PT401'; end if;
 return (select coalesce(sum(hashtext(d::text)),0)||':'||count(*) from am_op where not deleted)||'/'
  ||(select coalesce(sum(hashtext(d::text)),0)||':'||count(*) from am_ref)||'/'
  ||(select coalesce(sum(hashtext(day::text||txt)),0) from am_sit)||'/'
  ||(select coalesce(sum(hashtext(name||role||active::text)),0) from am_user)||'/'
  ||(select coalesce(sum(hashtext(k||v)),0) from am_cfg); end $$;

create or replace function am_setcode(p_code text, p_new text) returns void language plpgsql security definer set search_path=public as $$
declare u am_user := am_who(p_code,'{admin,dist,viewer}'); mn int;
begin
 mn := case when u.role='admin' then 8 else 4 end;
 if length(coalesce(p_new,'')) < mn then raise exception 'Code trop court'; end if;
 update am_user set h=sha256(convert_to(p_new,'UTF8')) where name=u.name;
 delete from am_session where name=u.name and h<>sha256(convert_to(p_code,'UTF8'));
exception when unique_violation then raise exception 'Ce code est déjà utilisé';
end $$;

create or replace function am_user(p_code text, p_name text, p_role text, p_new text) returns void language plpgsql security definer set search_path=public as $$
declare v_name text := btrim(coalesce(p_name,''));
begin perform am_who(p_code,'{admin}');
 if v_name='' or length(v_name)>30 or lower(v_name) in ('contrôleur','controleur','gérant','gerant','directeur') then raise exception 'Nom invalide'; end if;
 if p_role not in ('dist','viewer') then raise exception 'Rôle invalide'; end if;
 if length(coalesce(p_new,''))<4 then raise exception 'Code trop court'; end if;
 insert into am_user(name,role,h) values(v_name,p_role,sha256(convert_to(p_new,'UTF8')));
exception when unique_violation then raise exception 'Nom ou code déjà utilisé';
end $$;

create or replace function am_user_set(p_code text, p_name text, p_active boolean) returns void language plpgsql security definer set search_path=public as $$
begin perform am_who(p_code,'{admin}');
 update am_user set active=coalesce(p_active,true) where name=p_name and role<>'admin';
 if not coalesce(p_active,true) then delete from am_session where name=p_name; end if; end $$;

create or replace function am_user_reset(p_code text, p_name text, p_new text) returns void language plpgsql security definer set search_path=public as $$
begin perform am_who(p_code,'{admin}');
 if length(coalesce(p_new,''))<4 then raise exception 'Code trop court'; end if;
 update am_user set h=sha256(convert_to(p_new,'UTF8')) where name=p_name and role<>'admin';
 delete from am_session where name=p_name;
exception when unique_violation then raise exception 'Ce code est déjà utilisé';
end $$;

create or replace function am_unuser(p_code text, p_name text) returns void language plpgsql security definer set search_path=public as $$
begin perform am_who(p_code,'{admin}'); delete from am_user where name=p_name and role<>'admin'; end $$;

create or replace function am_cfg_set(p_code text, p_key text, p_val text) returns void language plpgsql security definer set search_path=public as $$
begin perform am_who(p_code,'{admin}');
 if (p_key='idle_min' and p_val ~ '^[0-9]{1,3}$' and p_val::int<=480) or (p_key='open_viewer' and p_val in ('0','1')) then
  insert into am_cfg(k,v) values(p_key,p_val) on conflict(k) do update set v=excluded.v;
 else raise exception 'Réglage invalide'; end if; end $$;

-- Rappel : le code du gérant fourni à l'installation (CHANGEZ-CE-CODE) doit avoir été changé dans Réglages.

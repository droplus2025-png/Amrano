-- À exécuter une fois dans Supabase > SQL Editor : réduit fortement la consommation de données des téléphones
drop function if exists am_ver(text);
create function am_ver(p_code text) returns text language plpgsql security definer set search_path=public as $$
begin
 if coalesce(p_code,'')<>'' then perform am_who(p_code,'{admin,dist}'); end if;
 return (select coalesce(sum(hashtext(d::text)),0)||':'||count(*) from am_op where not deleted)||'/'
  ||(select coalesce(sum(hashtext(d::text)),0)||':'||count(*) from am_ref)||'/'
  ||(select coalesce(sum(hashtext(day::text||txt)),0) from am_sit)||'/'
  ||(select count(*) from am_user); end $$;

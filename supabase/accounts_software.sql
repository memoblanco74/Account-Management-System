create table if not exists public.acc_software_auto (account_id text primary key, devices integer not null, updated_at timestamptz not null default now());
create table if not exists public.acc_software_meta (id integer primary key default 1 check (id=1), sig text, updated_at timestamptz not null default now());
alter table public.acc_software_auto enable row level security;
alter table public.acc_software_meta enable row level security;

create or replace function public._acc_app_key(p text) returns text language sql immutable set search_path to 'public' as $$
  select case
    when p ~* '^(java(\(tm\))? (se )?(runtime environment )?[0-9]|java [0-9]+ update|j2se runtime)' then 'java'
    when p ~* '^(ivanti secure access|pulse secure [0-9])' then 'ivanti-vpn'
    else trim(regexp_replace(regexp_replace(regexp_replace(regexp_replace(
      case when p ~* '^microsoft (office|visio|project) ' then regexp_replace(p,'\m20[0-9]{2}\M','','g') else p end,
      '\s*-\s*[a-z]{2}-[a-z]{2}$','','i'),
      '\s*\((x64|x86|64-bit|32-bit)[^)]*\)','','gi'),
      '(\s+-)?\s+v?[0-9]+(\.[0-9]+)+','','gi'),
      '\s+',' ','g'))
  end
$$;

create or replace function public._acc_ver(p text) returns numeric[] language sql immutable set search_path to 'public' as $$
  select coalesce(array_agg(left(m[1],15)::numeric order by o),'{}') from regexp_matches(coalesce(p,''),'([0-9]+)','g') with ordinality as t(m,o)
$$;

create or replace function public._acc_compute_software()
returns table(account_id text, devices integer, software text, wfh text)
language sql stable security definer set search_path to 'public' as $$
  with act as materialized (select id from installed_batches where active),
  newest as materialized (select max(scan_date) d from installed_computers where batch_id in (select id from act)),
  comp as materialized (
    select c.id, upper(substring(trim(c.name) from '-([A-Za-z0-9]+)$')) conv, c.app_ids
    from installed_computers c, newest
    where c.batch_id in (select id from act) and c.scan_date > newest.d - interval '90 days'
  ),
  codes as materialized (
    select a.id account_id, array_agg(distinct upper(trim(code)) order by upper(trim(code))) cs
    from accounts a cross join lateral regexp_split_to_table(coalesce(a.convention,''),'\|') code
    where trim(code) <> '' group by a.id
  ),
  grp as materialized (select distinct cs from codes),
  dev as materialized (select g.cs, c.id comp_id, c.app_ids from grp g join comp c on c.conv = any(g.cs)),
  tot as materialized (select cs, count(*)::int n from dev group by cs having count(*) >= 3),
  pairs as materialized (select d.cs, d.comp_id, u.app_id from dev d join tot t on t.cs=d.cs cross join lateral unnest(d.app_ids) u(app_id)),
  defs as materialized (
    select f.id, f.name, f.version, _acc_app_key(f.name) k, _acc_ver(f.version) v, _acc_ver(f.name) nv
    from installed_app_defs f
    where f.name ~* '^(ivanti secure access|pulse secure [0-9])'
       or f.name !~* '(visual c\+\+|redistributable|runtime dlls|driver|webview2|update health|\.net |windows desktop runtime|vulkan|intel\(r\)|intel®|realtek|nvidia|^amd |microsoft update|edge update|\mKB[0-9]{6}|^update for|maintenance service|tools for office|msxml|pulse secure|^pulse application launcher)'
  ),
  seen as materialized (select p.cs, f.k, p.comp_id from pairs p join defs f on f.id=p.app_id group by p.cs, f.k, p.comp_id),
  agg as materialized (select cs, k, count(*) n from seen group by cs, k),
  keep as materialized (select g.cs, g.k from agg g join tot t on t.cs=g.cs where g.n >= 0.7*t.n or g.k='ivanti-vpn'),
  used as materialized (select distinct cs, app_id from pairs),
  latest as materialized (
    select distinct on (u.cs, f.k) u.cs, f.k,
      replace(case when f.name ~ '[0-9]+\.[0-9]+' or coalesce(f.version,'')='' then f.name else f.name || ' ' || f.version end, ',', ' ') label
    from used u join defs f on f.id=u.app_id join keep kp on kp.cs=u.cs and kp.k=f.k
    order by u.cs, f.k, f.v desc, f.nv desc, f.name
  ),
  res as (
    select l.cs,
      string_agg(l.label, ', ' order by lower(l.label)) filter (where l.k <> 'ivanti-vpn') sw,
      string_agg(l.label, ', ' order by lower(l.label)) wf
    from latest l group by l.cs
  )
  select c.account_id, t.n, r.sw, r.wf from codes c join tot t on t.cs=c.cs join res r on r.cs=c.cs
$$;

create or replace function public.acc_refresh_software()
returns integer language plpgsql security definer set search_path to 'public' as $$
declare
  v_sig text;
  n integer;
begin
  if not pg_try_advisory_xact_lock(hashtext('acc_refresh_software')) then return 0; end if;
  select md5(concat_ws('|',
    (select string_agg(concat_ws(':',id,computers,apps), ',' order by id) from installed_batches where active),
    (select concat_ws(':',count(*),max(c.scan_date),sum(c.app_count)) from installed_computers c join installed_batches b on b.id=c.batch_id and b.active),
    (select string_agg(concat_ws(':',id,convention,md5(coalesce(software_apps,'')||'/'||coalesce(wfh_apps,''))), ',' order by id) from accounts)
  )) into v_sig;
  if v_sig is not distinct from (select sig from acc_software_meta where id=1) then return 0; end if;
  create temp table _acc_sw on commit drop as select * from _acc_compute_software();
  update accounts a set software_apps=coalesce(s.software,''), wfh_apps=coalesce(s.wfh,'') from _acc_sw s where a.id=s.account_id;
  get diagnostics n = row_count;
  delete from acc_software_auto where true;
  insert into acc_software_auto(account_id, devices) select account_id, devices from _acc_sw;
  select md5(concat_ws('|',
    (select string_agg(concat_ws(':',id,computers,apps), ',' order by id) from installed_batches where active),
    (select concat_ws(':',count(*),max(c.scan_date),sum(c.app_count)) from installed_computers c join installed_batches b on b.id=c.batch_id and b.active),
    (select string_agg(concat_ws(':',id,convention,md5(coalesce(software_apps,'')||'/'||coalesce(wfh_apps,''))), ',' order by id) from accounts)
  )) into v_sig;
  insert into acc_software_meta(id, sig) values (1, v_sig) on conflict (id) do update set sig=excluded.sig, updated_at=now();
  drop table _acc_sw;
  return n;
end $$;

revoke all on function public._acc_compute_software() from public, anon, authenticated;
revoke all on function public._acc_app_key(text) from public, anon, authenticated;
revoke all on function public._acc_ver(text) from public, anon, authenticated;
revoke all on function public.acc_refresh_software() from public, anon, authenticated;

select cron.schedule('acc-software-refresh', '*/10 * * * *', 'select public.acc_refresh_software()');

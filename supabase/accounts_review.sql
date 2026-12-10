create table if not exists public.acc_site_codes (code text primary key, site text not null default '', updated_by text, updated_at timestamptz not null default now());
create table if not exists public.acc_review_state (account_id text primary key, status text not null check (status in ('approved','skipped')), sig text, by_user text, at timestamptz not null default now());
create table if not exists public.acc_review_cache (account_id text primary key, proposal jsonb not null, sig text not null, computed_at timestamptz not null default now());
create table if not exists public.acc_review_codes (code text primary key, devices integer not null, cc integer not null, hq integer not null);
alter table public.acc_site_codes enable row level security;
alter table public.acc_review_state enable row level security;
alter table public.acc_review_cache enable row level security;
alter table public.acc_review_codes enable row level security;
insert into public.acc_site_codes(code, site) values ('1','Smart Village') on conflict (code) do nothing;

create or replace function public._acc_dev(p_name text)
returns table(kind text, typ text, site_code text, floor text, conv text)
language sql immutable set search_path to 'public' as $$
  with n as (select upper(trim(p_name)) raw, regexp_replace(upper(trim(p_name)),'-L$','') n2),
  k as (
    select raw, n2,
      case when n2 ~ '^[LD]-' or raw ~ '-L$' then 'wfh'
           when n2 ~ '^[CH][0-9]+[A-Z]-' then 'site'
           else 'other' end kd
    from n
  )
  select kd,
    case kd when 'wfh' then case when n2 ~ '^[LD]-' then substr(n2,1,1) else 'L' end
            when 'site' then substr(n2,1,1) end,
    case when kd='site' then regexp_replace(substring(n2 from '^[CH]([0-9]+)'), '^0+(?=[0-9])', '') end,
    case when kd='site' then substring(n2 from '^[CH][0-9]+([A-Z])') || substring(split_part(n2,'-',2) from '^[0-9]+') end,
    substring(n2 from '-([A-Z0-9]+)$')
  from k
$$;

create or replace function public.acc_refresh_review()
returns integer language plpgsql security definer set search_path to 'public' as $$
#variable_conflict use_column
declare
  v_sig text;
  n integer;
begin
  if not pg_try_advisory_xact_lock(hashtext('acc_refresh_review')) then return 0; end if;
  select md5(concat_ws('|',
    (select string_agg(concat_ws(':',id,computers,apps), ',' order by id) from installed_batches where active),
    (select concat_ws(':',count(*),max(c.scan_date),sum(c.app_count)) from installed_computers c join installed_batches b on b.id=c.batch_id and b.active),
    (select string_agg(concat_ws(':',id,convention), ',' order by id) from accounts)
  )) into v_sig;
  if v_sig is not distinct from (select sig from acc_software_meta where id=1) then return 0; end if;
  create temp table _rv on commit drop as
  with act as materialized (select id from installed_batches where active),
  newest as materialized (select max(scan_date) d from installed_computers where batch_id in (select id from act)),
  comp as materialized (
    select c.id, d.kind, d.typ, d.site_code, d.floor, d.conv, c.app_ids
    from installed_computers c cross join newest cross join lateral _acc_dev(c.name) d
    where c.batch_id in (select id from act) and c.scan_date > newest.d - interval '90 days'
      and d.kind in ('site','wfh') and d.conv is not null
  ),
  codes as materialized (
    select a.id account_id, array_agg(distinct upper(trim(code)) order by upper(trim(code))) cs
    from accounts a cross join lateral regexp_split_to_table(coalesce(a.convention,''),'\|') code
    where trim(code) <> '' group by a.id
  ),
  grp as materialized (select distinct cs from codes),
  dev as materialized (
    select g.cs, c.id comp_id, c.kind, c.typ, c.floor, c.app_ids,
      case when c.kind='wfh' then 'W' else c.site_code end scope
    from grp g join comp c on c.conv = any(g.cs)
  ),
  tot as materialized (
    select cs, scope, count(*)::int n, count(*) filter (where typ='C')::int cc, count(*) filter (where typ='H')::int hq
    from dev group by cs, scope
  ),
  pairs as materialized (
    select d.cs, d.scope, d.comp_id, u.app_id
    from dev d join tot t on t.cs=d.cs and t.scope=d.scope and t.n >= 3
    cross join lateral unnest(d.app_ids) u(app_id)
  ),
  defs as materialized (
    select f.id, f.name, f.version, _acc_app_key(f.name) k, _acc_ver(f.version) v, _acc_ver(f.name) nv
    from installed_app_defs f
    where f.name ~* '^(ivanti secure access|pulse secure [0-9])'
       or f.name !~* '(visual c\+\+|redistributable|runtime dlls|driver|webview2|update health|\.net |windows desktop runtime|vulkan|intel\(r\)|intel®|realtek|nvidia|^amd |microsoft update|edge update|\mKB[0-9]{6}|^update for|maintenance service|tools for office|msxml|pulse secure|^pulse application launcher)'
  ),
  seen as materialized (
    select p.cs, p.scope, f.k, p.comp_id from pairs p join defs f on f.id=p.app_id
    where p.scope='W' or f.k <> 'ivanti-vpn'
    group by p.cs, p.scope, f.k, p.comp_id
  ),
  agg as materialized (select cs, scope, k, count(*) n from seen group by cs, scope, k),
  keep as materialized (
    select g.cs, g.scope, g.k from agg g join tot t on t.cs=g.cs and t.scope=g.scope
    where g.n >= 0.7*t.n or (g.scope='W' and g.k='ivanti-vpn')
  ),
  used as materialized (select distinct cs, scope, app_id from pairs),
  latest as materialized (
    select distinct on (u.cs, u.scope, f.k) u.cs, u.scope, f.k,
      replace(case when f.name ~ '[0-9]+\.[0-9]+' or coalesce(f.version,'')='' then f.name else f.name || ' ' || f.version end, ',', ' ') label
    from used u join defs f on f.id=u.app_id join keep kp on kp.cs=u.cs and kp.scope=u.scope and kp.k=f.k
    order by u.cs, u.scope, f.k, f.v desc, f.nv desc, f.name
  ),
  res as materialized (
    select cs, scope, string_agg(label, ', ' order by lower(label)) sw from latest group by cs, scope
  ),
  fl as materialized (
    select cs, scope, jsonb_agg(jsonb_build_object('f', floor, 'n', n) order by n desc, floor) fls
    from (select cs, scope, floor, count(*)::int n from dev where kind='site' and floor is not null group by cs, scope, floor) x
    group by cs, scope
  ),
  props as materialized (
    select g.cs,
      jsonb_build_object(
        'sites', coalesce((select jsonb_agg(jsonb_build_object('code', t.scope, 'n', t.n, 'cc', t.cc, 'hq', t.hq,
                    'floors', coalesce(f.fls,'[]'::jsonb), 'apps', r.sw) order by t.n desc, t.scope)
                  from tot t left join res r on r.cs=t.cs and r.scope=t.scope left join fl f on f.cs=t.cs and f.scope=t.scope
                  where t.cs=g.cs and t.scope <> 'W'),'[]'::jsonb),
        'wfh', (select jsonb_build_object('n', t.n, 'apps', r.sw)
                from tot t left join res r on r.cs=t.cs and r.scope=t.scope where t.cs=g.cs and t.scope='W')
      ) proposal
    from grp g
  )
  select c.account_id, p.proposal, md5(p.proposal::text) sig,
    (select coalesce(sum(t.n),0)::int from tot t where t.cs=c.cs) devices
  from codes c join props p on p.cs=c.cs;
  insert into acc_review_cache(account_id, proposal, sig, computed_at)
    select account_id, proposal, sig, now() from _rv
    on conflict (account_id) do update set proposal=excluded.proposal, sig=excluded.sig, computed_at=excluded.computed_at;
  get diagnostics n = row_count;
  delete from acc_review_cache where account_id not in (select account_id from _rv);
  delete from acc_software_auto where true;
  insert into acc_software_auto(account_id, devices) select account_id, devices from _rv where devices >= 3;
  delete from acc_review_codes where true;
  insert into acc_review_codes(code, devices, cc, hq)
    select d.site_code, count(*)::int, count(*) filter (where d.typ='C')::int, count(*) filter (where d.typ='H')::int
    from installed_computers c cross join lateral _acc_dev(c.name) d
    where c.batch_id in (select id from installed_batches where active)
      and c.scan_date > (select max(scan_date) from installed_computers where batch_id in (select id from installed_batches where active)) - interval '90 days'
      and d.kind='site' and d.site_code is not null
    group by d.site_code;
  insert into acc_software_meta(id, sig) values (1, v_sig) on conflict (id) do update set sig=excluded.sig, updated_at=now();
  drop table _rv;
  return n;
end $$;

create or replace function public.acc_refresh_software()
returns integer language sql security definer set search_path to 'public' as $$
  select public.acc_refresh_review()
$$;

drop function if exists public._acc_compute_software();

create or replace function public.acc_review_data(payload jsonb)
returns jsonb language plpgsql security definer set search_path to 'public' as $$
declare
  me jsonb := _acc_auth(payload, 'canEdit');
begin
  return jsonb_build_object(
    'computed_at', (select max(computed_at) from acc_review_cache),
    'codes', coalesce((
      select jsonb_agg(jsonb_build_object('code', x.code, 'site', coalesce(s.site,''), 'devices', coalesce(c.devices,0), 'cc', coalesce(c.cc,0), 'hq', coalesce(c.hq,0))
        order by case when x.code ~ '^[0-9]+$' then x.code::int else 999 end, x.code)
      from (select code from acc_review_codes union select code from acc_site_codes) x
      left join acc_site_codes s on s.code=x.code
      left join acc_review_codes c on c.code=x.code), '[]'::jsonb),
    'rows', coalesce((
      select jsonb_agg(jsonb_build_object(
        'id', a.id,
        'sig', k.sig,
        'status', st.status,
        'by', st.by_user,
        'at', st.at,
        'changed', (st.status='approved' and st.sig is distinct from k.sig),
        'proposal', case when k.proposal is null then null else jsonb_build_object(
          'wfh', k.proposal->'wfh',
          'sites', coalesce((select jsonb_agg(e || jsonb_build_object('site', nullif(s.site,'')) order by o)
                             from jsonb_array_elements(k.proposal->'sites') with ordinality t(e,o)
                             left join acc_site_codes s on s.code = t.e->>'code'), '[]'::jsonb)) end)
        order by a.name)
      from accounts a
      left join acc_review_cache k on k.account_id=a.id
      left join acc_review_state st on st.account_id=a.id
      where a.archived_at is null), '[]'::jsonb));
end $$;

create or replace function public.acc_site_codes_save(payload jsonb)
returns jsonb language plpgsql security definer set search_path to 'public' as $$
declare
  me jsonb := _acc_auth(payload, 'canEdit');
  e jsonb;
  n integer := 0;
  c text;
begin
  for e in select * from jsonb_array_elements(coalesce(payload->'codes','[]'::jsonb)) loop
    c := upper(trim(coalesce(e->>'code','')));
    if c !~ '^[A-Z0-9]{1,4}$' then continue; end if;
    insert into acc_site_codes(code, site, updated_by, updated_at) values (c, left(trim(coalesce(e->>'site','')),100), me->>'username', now())
      on conflict (code) do update set site=excluded.site, updated_by=excluded.updated_by, updated_at=now();
    n := n + 1;
  end loop;
  insert into accountlogs(created_at, username, action, details) values (now(), me->>'username', 'Site Codes Updated', n || ' codes saved');
  return jsonb_build_object('message', n || ' site codes saved.');
end $$;

create or replace function public.acc_review_apply(payload jsonb)
returns jsonb language plpgsql security definer set search_path to 'public' as $$
declare
  me jsonb := _acc_auth(payload, 'canEdit');
  r accounts;
  nw accounts;
  e jsonb;
  i integer := 0;
  made integer := 0;
  v_site text := nullif(trim(coalesce(payload->>'site','')),'');
begin
  update accounts set
    site = coalesce(v_site, site),
    floor = coalesce(payload->>'floor', floor),
    software_apps = coalesce(payload->>'software_apps', software_apps),
    wfh_apps = coalesce(payload->>'wfh_apps', wfh_apps)
  where id = payload->>'id';
  if not found then raise exception 'Account not found.'; end if;
  select * into r from accounts where id = payload->>'id';
  for e in select * from jsonb_array_elements(coalesce(payload->'extras','[]'::jsonb)) loop
    i := i + 1;
    if coalesce(trim(e->>'site'),'') = '' then continue; end if;
    if exists (select 1 from accounts where lower(trim(name))=lower(trim(r.name)) and lower(trim(site))=lower(trim(e->>'site'))) then continue; end if;
    nw := r;
    nw.id := 'acc-' || (extract(epoch from clock_timestamp())*1000)::bigint || '-' || i;
    nw.site := trim(e->>'site');
    nw.floor := coalesce(e->>'floor','');
    nw.software_apps := coalesce(e->>'software_apps', r.software_apps);
    nw.archived_at := null;
    nw.archived_by := null;
    insert into accounts select nw.*;
    insert into acc_review_state(account_id, status, sig, by_user, at)
      values (nw.id, 'approved', (select sig from acc_review_cache where account_id = r.id), me->>'username', now());
    made := made + 1;
  end loop;
  insert into acc_review_state(account_id, status, sig, by_user, at)
    values (r.id, 'approved', (select sig from acc_review_cache where account_id = r.id), me->>'username', now())
    on conflict (account_id) do update set status='approved', sig=excluded.sig, by_user=excluded.by_user, at=now();
  insert into accountlogs(created_at, username, action, details)
    values (now(), me->>'username', 'Review Approved', left(r.name || ' (' || r.site || ')' || case when made>0 then ' +' || made || ' cards' else '' end, 1000));
  return jsonb_build_object('message', 'Approved', 'created', made);
end $$;

create or replace function public.acc_review_set_status(payload jsonb)
returns jsonb language plpgsql security definer set search_path to 'public' as $$
declare
  me jsonb := _acc_auth(payload, 'canEdit');
  v_status text := payload->>'status';
begin
  if v_status = 'pending' then
    delete from acc_review_state where account_id in (select jsonb_array_elements_text(payload->'ids'));
  elsif v_status = 'skipped' then
    insert into acc_review_state(account_id, status, sig, by_user, at)
      select i, 'skipped', (select sig from acc_review_cache where account_id=i), me->>'username', now()
      from jsonb_array_elements_text(payload->'ids') i
      on conflict (account_id) do update set status='skipped', sig=excluded.sig, by_user=excluded.by_user, at=now();
  else
    raise exception 'Invalid status.';
  end if;
  return jsonb_build_object('message','ok');
end $$;

revoke all on function public._acc_dev(text) from public, anon, authenticated;
revoke all on function public.acc_refresh_review() from public, anon, authenticated;
revoke all on function public.acc_refresh_software() from public, anon, authenticated;
grant execute on function public.acc_review_data(jsonb) to anon, authenticated;
grant execute on function public.acc_site_codes_save(jsonb) to anon, authenticated;
grant execute on function public.acc_review_apply(jsonb) to anon, authenticated;
grant execute on function public.acc_review_set_status(jsonb) to anon, authenticated;

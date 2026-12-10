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

revoke all on function public._acc_app_key(text) from public, anon, authenticated;
revoke all on function public._acc_ver(text) from public, anon, authenticated;

select cron.schedule('acc-software-refresh', '0 3 * * 0', 'select public.acc_refresh_software()');

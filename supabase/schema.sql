-- AIM Team Former — complete Supabase schema
-- Run this once in a fresh Supabase project (SQL Editor → New query → Run).
-- The live project "nhdcl-team-former" already has it; you only need this to rebuild elsewhere.
--
-- Security model: the tables are not reachable from the browser at all (RLS on, no policies,
-- privileges revoked). The app talks only to the tf_* functions below. Admin functions check a
-- login token; tokens are random, stored only as SHA-256 hashes, and expire after 12 hours.

create extension if not exists pgcrypto with schema extensions;

-- ───────────────────────── tables ─────────────────────────
create table if not exists public.tf_admins (
  id uuid primary key default gen_random_uuid(),
  username text not null unique check (username ~ '^[a-z0-9._-]{3,32}$'),
  pw_hash text not null,
  role text not null default 'admin' check (role in ('owner','admin')),
  fails int not null default 0,
  locked_until timestamptz,
  created_at timestamptz not null default now()
);

create table if not exists public.tf_tokens (
  token_hash text primary key,
  admin_id uuid not null references public.tf_admins(id) on delete cascade,
  expires_at timestamptz not null
);

create table if not exists public.tf_sessions (
  id uuid primary key default gen_random_uuid(),
  code text not null unique,
  title text not null,
  num_teams int not null default 4 check (num_teams between 2 and 100),
  pin_hash text,                      -- legacy, unused
  status text not null default 'open' check (status in ('open','closed','assigned')),
  late_join boolean not null default false,
  created_by uuid references public.tf_admins(id) on delete set null,
  created_at timestamptz not null default now()
);

create table if not exists public.tf_attendees (
  id uuid primary key default gen_random_uuid(),
  session_id uuid not null references public.tf_sessions(id) on delete cascade,
  name text not null check (char_length(name) between 1 and 60),
  ticket text not null,
  team int,
  created_at timestamptz not null default now(),
  unique (session_id, ticket)
);
create index if not exists tf_attendees_session_idx on public.tf_attendees(session_id);

alter table public.tf_admins    enable row level security;
alter table public.tf_tokens    enable row level security;
alter table public.tf_sessions  enable row level security;
alter table public.tf_attendees enable row level security;
revoke all on public.tf_admins, public.tf_tokens, public.tf_sessions, public.tf_attendees from anon, authenticated;

-- ───────────────────────── internal helpers ─────────────────────────
create or replace function public.tf_rand(n int) returns text
language sql volatile set search_path = public as $$
  select string_agg(substr('ABCDEFGHJKMNPQRSTUVWXYZ23456789', 1 + floor(random()*31)::int, 1), '')
  from generate_series(1, n);
$$;

create or replace function public.tf_whoami(p_token text) returns public.tf_admins
language plpgsql security definer set search_path = public, extensions as $$
declare a tf_admins;
begin
  select ad.* into a from tf_tokens t join tf_admins ad on ad.id = t.admin_id
   where t.token_hash = encode(digest(coalesce(p_token,''), 'sha256'), 'hex') and t.expires_at > now();
  return a;
end $$;

create or replace function public.tf_issue_token(p_admin uuid) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare tok text := encode(gen_random_bytes(32), 'hex');
begin
  delete from tf_tokens where expires_at < now();
  insert into tf_tokens(token_hash, admin_id, expires_at) values (encode(digest(tok,'sha256'),'hex'), p_admin, now() + interval '12 hours');
  return tok;
end $$;

create or replace function public.tf_sess(p_code text) returns public.tf_sessions
language sql stable security definer set search_path = public as $$
  select * from tf_sessions where code = upper(trim(coalesce(p_code,'')))
$$;

-- ───────────────────────── public (attendee) functions ─────────────────────────
create or replace function public.tf_session_public(p_code text) returns json
language sql stable security definer set search_path = public as $$
  select json_build_object('title', s.title, 'status', s.status, 'late_join', s.late_join,
    'num_teams', s.num_teams, 'count', (select count(*) from tf_attendees a where a.session_id = s.id))
  from tf_sessions s where s.code = upper(trim(p_code));
$$;

create or replace function public.tf_checkin(p_code text, p_name text) returns json
language plpgsql security definer set search_path = public as $$
declare s tf_sessions; t text; tm int; nid uuid; nm text := regexp_replace(trim(coalesce(p_name,'')), '\s+', ' ', 'g');
begin
  select * into s from tf_sessions where code = upper(trim(p_code)) for update;
  if not found then return json_build_object('error','Event not found'); end if;
  if char_length(nm) not between 1 and 60 then return json_build_object('error','Please enter your name (up to 60 characters)'); end if;
  if s.status = 'closed' or (s.status = 'assigned' and not s.late_join) then
    return json_build_object('error','Check-in is closed for this event');
  end if;
  if (select count(*) from tf_attendees where session_id = s.id) >= 2000 then
    return json_build_object('error','This event is full');
  end if;
  if s.status = 'assigned' then   -- late arrival: smallest team
    select g.team into tm from generate_series(1, s.num_teams) g(team)
      left join tf_attendees a on a.session_id = s.id and a.team = g.team
      group by g.team order by count(a.id), random() limit 1;
  end if;
  loop
    t := 'AIM-' || tf_rand(5);
    exit when not exists (select 1 from tf_attendees where session_id = s.id and ticket = t);
  end loop;
  insert into tf_attendees(session_id, name, ticket, team) values (s.id, nm, t, tm) returning id into nid;
  return json_build_object('id', nid, 'ticket', t);
end $$;

create or replace function public.tf_ticket(p_id uuid) returns json
language sql stable security definer set search_path = public as $$
  select json_build_object('name', a.name, 'ticket', a.ticket, 'team', a.team, 'checked_in', a.created_at,
    'title', s.title, 'code', s.code, 'status', s.status, 'num_teams', s.num_teams,
    'team_size', (select count(*) from tf_attendees b where b.session_id = s.id and b.team = a.team and a.team is not null))
  from tf_attendees a join tf_sessions s on s.id = a.session_id where a.id = p_id;
$$;

-- ───────────────────────── sign-in ─────────────────────────
create or replace function public.tf_setup_needed() returns boolean
language sql stable security definer set search_path = public as $$ select not exists (select 1 from tf_admins) $$;

create or replace function public.tf_setup_owner(p_username text, p_password text) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare u text := lower(trim(coalesce(p_username,''))); nid uuid;
begin
  lock table tf_admins in exclusive mode;
  if exists (select 1 from tf_admins) then return json_build_object('error','Setup is already done — please sign in'); end if;
  if u !~ '^[a-z0-9._-]{3,32}$' then return json_build_object('error','Username: 3–32 letters, numbers, dot, dash or underscore'); end if;
  if char_length(coalesce(p_password,'')) < 8 then return json_build_object('error','Password must be at least 8 characters'); end if;
  insert into tf_admins(username, pw_hash, role) values (u, crypt(p_password, gen_salt('bf')), 'owner') returning id into nid;
  return json_build_object('token', tf_issue_token(nid), 'username', u, 'role', 'owner');
end $$;

create or replace function public.tf_login(p_username text, p_password text) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare a tf_admins;
begin
  select * into a from tf_admins where username = lower(trim(coalesce(p_username,'')));
  if not found then return json_build_object('error','Wrong username or password'); end if;
  if a.locked_until > now() then return json_build_object('error','Too many attempts — try again in 15 minutes'); end if;
  if a.pw_hash <> crypt(coalesce(p_password,''), a.pw_hash) then
    update tf_admins set fails = case when fails + 1 >= 8 then 0 else fails + 1 end,
      locked_until = case when fails + 1 >= 8 then now() + interval '15 minutes' else locked_until end where id = a.id;
    return json_build_object('error','Wrong username or password');
  end if;
  update tf_admins set fails = 0, locked_until = null where id = a.id;
  return json_build_object('token', tf_issue_token(a.id), 'username', a.username, 'role', a.role);
end $$;

create or replace function public.tf_logout(p_token text) returns json
language sql security definer set search_path = public, extensions as $$
  delete from tf_tokens where token_hash = encode(digest(coalesce(p_token,''),'sha256'),'hex');
  select json_build_object('ok', true);
$$;

create or replace function public.tf_me(p_token text) returns json
language plpgsql security definer set search_path = public as $$
declare a tf_admins := tf_whoami(p_token);
begin
  if a.id is null then return json_build_object('error','auth'); end if;
  return json_build_object('username', a.username, 'role', a.role, 'id', a.id);
end $$;

create or replace function public.tf_change_password(p_token text, p_old text, p_new text) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare a tf_admins := tf_whoami(p_token);
begin
  if a.id is null then return json_build_object('error','auth'); end if;
  if a.pw_hash <> crypt(coalesce(p_old,''), a.pw_hash) then return json_build_object('error','Current password is wrong'); end if;
  if char_length(coalesce(p_new,'')) < 8 then return json_build_object('error','New password must be at least 8 characters'); end if;
  update tf_admins set pw_hash = crypt(p_new, gen_salt('bf')) where id = a.id;
  delete from tf_tokens where admin_id = a.id and token_hash <> encode(extensions.digest(p_token,'sha256'),'hex');
  return json_build_object('ok', true);
end $$;

-- ───────────────────────── admin: events ─────────────────────────
create or replace function public.tf_admin_events(p_token text) returns json
language plpgsql security definer set search_path = public as $$
declare a tf_admins := tf_whoami(p_token);
begin
  if a.id is null then return json_build_object('error','auth'); end if;
  return json_build_object('events', coalesce((select json_agg(json_build_object('code', s.code, 'title', s.title, 'status', s.status,
      'num_teams', s.num_teams, 'created_at', s.created_at, 'created_by', (select username from tf_admins x where x.id = s.created_by),
      'count', (select count(*) from tf_attendees t where t.session_id = s.id)) order by s.created_at desc) from tf_sessions s), '[]'::json));
end $$;

create or replace function public.tf_admin_create_event(p_token text, p_title text, p_teams int) returns json
language plpgsql security definer set search_path = public as $$
declare a tf_admins := tf_whoami(p_token); c text;
begin
  if a.id is null then return json_build_object('error','auth'); end if;
  if char_length(trim(coalesce(p_title,''))) not between 1 and 80 then return json_build_object('error','Title must be 1–80 characters'); end if;
  if p_teams is null or p_teams not between 2 and 100 then return json_build_object('error','Teams must be between 2 and 100'); end if;
  loop c := tf_rand(6); exit when not exists (select 1 from tf_sessions where code = c); end loop;
  insert into tf_sessions(code, title, num_teams, created_by) values (c, trim(p_title), p_teams, a.id);
  return json_build_object('code', c);
end $$;

create or replace function public.tf_admin_event(p_token text, p_code text) returns json
language plpgsql security definer set search_path = public as $$
declare a tf_admins := tf_whoami(p_token); s tf_sessions := tf_sess(p_code);
begin
  if a.id is null then return json_build_object('error','auth'); end if;
  if s.id is null then return json_build_object('error','Event not found'); end if;
  return json_build_object('title', s.title, 'code', s.code, 'status', s.status, 'late_join', s.late_join, 'num_teams', s.num_teams,
    'attendees', coalesce((select json_agg(json_build_object('id', t.id, 'name', t.name, 'ticket', t.ticket, 'team', t.team, 'at', t.created_at) order by t.created_at)
      from tf_attendees t where t.session_id = s.id), '[]'::json));
end $$;

create or replace function public.tf_admin_set_status(p_token text, p_code text, p_status text) returns json
language plpgsql security definer set search_path = public as $$
declare a tf_admins := tf_whoami(p_token); s tf_sessions := tf_sess(p_code);
begin
  if a.id is null then return json_build_object('error','auth'); end if;
  if s.id is null then return json_build_object('error','Event not found'); end if;
  if p_status not in ('open','closed') then return json_build_object('error','Bad status'); end if;
  if p_status = 'open' then update tf_attendees set team = null where session_id = s.id; end if;
  update tf_sessions set status = p_status, late_join = false where id = s.id;
  return json_build_object('ok', true);
end $$;

create or replace function public.tf_admin_set_late(p_token text, p_code text, p_on boolean) returns json
language plpgsql security definer set search_path = public as $$
declare a tf_admins := tf_whoami(p_token); s tf_sessions := tf_sess(p_code);
begin
  if a.id is null then return json_build_object('error','auth'); end if;
  if s.id is null then return json_build_object('error','Event not found'); end if;
  update tf_sessions set late_join = coalesce(p_on,false) where id = s.id;
  return json_build_object('ok', true);
end $$;

-- random, balanced: shuffle everyone, then deal round-robin so team sizes differ by at most 1
create or replace function public.tf_admin_assign(p_token text, p_code text, p_teams int) returns json
language plpgsql security definer set search_path = public as $$
declare a tf_admins := tf_whoami(p_token); s tf_sessions := tf_sess(p_code); n int;
begin
  if a.id is null then return json_build_object('error','auth'); end if;
  if s.id is null then return json_build_object('error','Event not found'); end if;
  if p_teams is null or p_teams not between 2 and 100 then return json_build_object('error','Teams must be between 2 and 100'); end if;
  select count(*) into n from tf_attendees where session_id = s.id;
  if n < p_teams then return json_build_object('error', format('Only %s people checked in — need at least %s for %s teams', n, p_teams, p_teams)); end if;
  with r as (select id, row_number() over (order by random()) rn from tf_attendees where session_id = s.id)
  update tf_attendees t set team = ((r.rn - 1) % p_teams) + 1 from r where t.id = r.id;
  update tf_sessions set num_teams = p_teams, status = 'assigned' where id = s.id;
  return json_build_object('ok', true);
end $$;

create or replace function public.tf_admin_add(p_token text, p_code text, p_name text) returns json
language plpgsql security definer set search_path = public as $$
declare a tf_admins := tf_whoami(p_token); s tf_sessions := tf_sess(p_code); t text; tm int; nid uuid;
  nm text := regexp_replace(trim(coalesce(p_name,'')), '\s+', ' ', 'g');
begin
  if a.id is null then return json_build_object('error','auth'); end if;
  if s.id is null then return json_build_object('error','Event not found'); end if;
  if char_length(nm) not between 1 and 60 then return json_build_object('error','Name must be 1–60 characters'); end if;
  if s.status = 'assigned' then
    select g.team into tm from generate_series(1, s.num_teams) g(team)
      left join tf_attendees x on x.session_id = s.id and x.team = g.team group by g.team order by count(x.id), random() limit 1;
  end if;
  loop t := 'AIM-' || tf_rand(5); exit when not exists (select 1 from tf_attendees where session_id = s.id and ticket = t); end loop;
  insert into tf_attendees(session_id, name, ticket, team) values (s.id, nm, t, tm) returning id into nid;
  return json_build_object('id', nid, 'ticket', t);
end $$;

create or replace function public.tf_admin_remove(p_token text, p_code text, p_id uuid) returns json
language plpgsql security definer set search_path = public as $$
declare a tf_admins := tf_whoami(p_token); s tf_sessions := tf_sess(p_code);
begin
  if a.id is null then return json_build_object('error','auth'); end if;
  delete from tf_attendees where id = p_id and session_id = s.id;
  return json_build_object('ok', true);
end $$;

create or replace function public.tf_admin_delete_event(p_token text, p_code text) returns json
language plpgsql security definer set search_path = public as $$
declare a tf_admins := tf_whoami(p_token);
begin
  if a.id is null then return json_build_object('error','auth'); end if;
  delete from tf_sessions where code = upper(trim(coalesce(p_code,'')));
  return json_build_object('ok', true);
end $$;

create or replace function public.tf_admin_verify(p_token text, p_id uuid) returns json
language plpgsql security definer set search_path = public as $$
declare a tf_admins := tf_whoami(p_token);
begin
  if a.id is null then return json_build_object('error','auth'); end if;
  return json_build_object('ticket', tf_ticket(p_id));
end $$;

-- ───────────────────────── admin: accounts (owner only) ─────────────────────────
create or replace function public.tf_admin_list(p_token text) returns json
language plpgsql security definer set search_path = public as $$
declare a tf_admins := tf_whoami(p_token);
begin
  if a.id is null then return json_build_object('error','auth'); end if;
  if a.role <> 'owner' then return json_build_object('error','Only the owner can manage admins'); end if;
  return json_build_object('admins', (select json_agg(json_build_object('id', id, 'username', username, 'role', role, 'created_at', created_at) order by created_at) from tf_admins));
end $$;

create or replace function public.tf_admin_create(p_token text, p_username text, p_password text, p_role text) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare a tf_admins := tf_whoami(p_token); u text := lower(trim(coalesce(p_username,'')));
begin
  if a.id is null then return json_build_object('error','auth'); end if;
  if a.role <> 'owner' then return json_build_object('error','Only the owner can add admins'); end if;
  if u !~ '^[a-z0-9._-]{3,32}$' then return json_build_object('error','Username: 3–32 letters, numbers, dot, dash or underscore'); end if;
  if char_length(coalesce(p_password,'')) < 8 then return json_build_object('error','Password must be at least 8 characters'); end if;
  if p_role not in ('owner','admin') then return json_build_object('error','Bad role'); end if;
  if exists (select 1 from tf_admins where username = u) then return json_build_object('error','That username is taken'); end if;
  insert into tf_admins(username, pw_hash, role) values (u, crypt(p_password, gen_salt('bf')), p_role);
  return json_build_object('ok', true);
end $$;

create or replace function public.tf_admin_delete(p_token text, p_id uuid) returns json
language plpgsql security definer set search_path = public as $$
declare a tf_admins := tf_whoami(p_token);
begin
  if a.id is null then return json_build_object('error','auth'); end if;
  if a.role <> 'owner' then return json_build_object('error','Only the owner can remove admins'); end if;
  if p_id = a.id then return json_build_object('error','You can''t remove yourself'); end if;
  delete from tf_admins where id = p_id;
  return json_build_object('ok', true);
end $$;

-- ───────────────────────── permissions ─────────────────────────
revoke execute on all functions in schema public from public, anon, authenticated;
grant execute on function
  public.tf_session_public(text), public.tf_checkin(text,text), public.tf_ticket(uuid),
  public.tf_setup_needed(), public.tf_setup_owner(text,text), public.tf_login(text,text), public.tf_logout(text), public.tf_me(text),
  public.tf_change_password(text,text,text),
  public.tf_admin_events(text), public.tf_admin_create_event(text,text,int), public.tf_admin_event(text,text),
  public.tf_admin_set_status(text,text,text), public.tf_admin_set_late(text,text,boolean), public.tf_admin_assign(text,text,int),
  public.tf_admin_add(text,text,text), public.tf_admin_remove(text,text,uuid), public.tf_admin_delete_event(text,text),
  public.tf_admin_verify(text,uuid), public.tf_admin_list(text), public.tf_admin_create(text,text,text,text),
  public.tf_admin_delete(text,uuid)
to anon, authenticated;

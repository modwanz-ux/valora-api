-- VALORA Cloud Profile, Role, Banner, Ring, Flame Style & Layout Migration
-- Jalankan sekali di Supabase Dashboard -> SQL Editor -> Run

alter table public.valora_accounts
  add column if not exists role text not null default 'user',
  add column if not exists banner_data_url text,
  add column if not exists ring_id text not null default 'matte_obsidian',
  add column if not exists badge_id text not null default 'none',
  add column if not exists layout_id text not null default 'klasik',
  add column if not exists pattern_id text not null default 'otomatis',
  add column if not exists accent_color_index integer not null default 0,
  add column if not exists bg_opacity real not null default 0.65,
  add column if not exists flame_style integer,
  add column if not exists public_visible boolean not null default true,
  add column if not exists bio text not null default '',
  add column if not exists streak_days integer not null default 0,
  add column if not exists claimed_tiers text not null default '[]';

-- Pastikan akun admin memiliki role 'admin' secara permanen di database
update public.valora_accounts
set role = 'admin'
where username_lower = 'admin';

-- Deskline en Supabase. No modifica tu base D1.
create table if not exists auditoria(
  id bigint generated always as identity primary key,
  usuario_id text,
  tipo text not null check (tipo in ('registro','inicio_sesion','inicio_fallido','cambio_contrasena','eliminacion_cuenta','reporte_usuario','bloqueo','cambio_foto','otro')),
  detalle text,
  metadatos jsonb not null default '{}',
  ip inet,
  navegador text,
  huella text,
  alerta text,
  revision text not null default 'automatica' check (revision in ('automatica','manual')),
  estado text not null default 'finalizado' check (estado in ('pendiente','en_revision','finalizado')),
  creado_en timestamptz not null default now()
);
create index if not exists aud_usuario on auditoria(usuario_id, creado_en);
create index if not exists aud_ip on auditoria(ip, creado_en);
create index if not exists aud_huella on auditoria(huella, creado_en);

create or replace function marcar_alertas() returns trigger language plpgsql as $$
begin
  new.creado_en := now();
  if new.tipo = 'registro' and (select count(distinct usuario_id) from auditoria
      where tipo = 'registro' and creado_en > now() - interval '24 hours'
      and usuario_id is distinct from new.usuario_id
      and (huella = new.huella or ip = new.ip)) >= 2 then
    new.alerta := 'posibles cuentas multiples';
  elsif new.tipo = 'inicio_fallido' and (select count(*) from auditoria
      where tipo = 'inicio_fallido' and usuario_id = new.usuario_id
      and creado_en > now() - interval '15 minutes') >= 4 then
    new.alerta := 'intentos fallidos repetidos';
  end if;
  if new.alerta is not null or new.tipo = 'reporte_usuario' then
    new.estado := 'pendiente'; new.revision := 'manual';
  end if;
  return new;
end $$;
drop trigger if exists aud_alertas on auditoria;
create trigger aud_alertas before insert on auditoria for each row execute function marcar_alertas();

create table if not exists perfiles(
  id text primary key, usuario text unique not null, correo text,
  ciudad text, nacimiento date, intereses text[] not null default '{}',
  publico boolean not null default false
);
create table if not exists bloqueos(
  de text, a text, creado_en timestamptz default now(), primary key(de, a)
);
create table if not exists notificaciones(
  id bigint generated always as identity primary key,
  para text not null, de text not null,
  tipo text not null check (tipo in ('visita','me_gusta','mensaje')),
  leida boolean not null default false,
  creado_en timestamptz not null default now()
);

-- Filtro por ciudad, edad e intereses. Menores y adultos no se cruzan.
create or replace function buscar_perfiles(yo text, p_ciudad text default null,
  edad_min int default 13, edad_max int default 120, p_intereses text[] default null)
returns table(id text, usuario text, ciudad text, edad int, intereses text[])
language sql stable as $$
  select p.id, p.usuario, p.ciudad, date_part('year', age(p.nacimiento))::int, p.intereses
  from perfiles p join perfiles v on v.id = yo
  where p.id <> yo and p.publico
    and (date_part('year', age(p.nacimiento)) < 18) = (date_part('year', age(v.nacimiento)) < 18)
    and date_part('year', age(p.nacimiento)) between edad_min and edad_max
    and (p_ciudad is null or lower(p.ciudad) = lower(p_ciudad))
    and (p_intereses is null or p.intereses && p_intereses)
    and not exists (select 1 from bloqueos b where (b.de = yo and b.a = p.id) or (b.de = p.id and b.a = yo))
  limit 50
$$;

-- Sin políticas: solo el servidor (service_role) puede leer o escribir.
alter table auditoria enable row level security;
alter table perfiles enable row level security;
alter table bloqueos enable row level security;
alter table notificaciones enable row level security;

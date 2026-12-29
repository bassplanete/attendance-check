-- 학원 출석체크 (attendance-check) Supabase 스키마 — 1단계 출석
-- ============================================================================
-- · 모든 테이블·함수는 att_ 접두사로 단어장(wordcard-practice: app_settings, students, test_logs,
--   student_words, word_overrides, login_attempts)과 AI 단톡방(ai_chat_*)과 완전히 분리한다.
-- · 테이블 직접 접근(anon/authenticated)은 RLS(정책 0개) + REVOKE 로 막고, 브라우저는 아래
--   SECURITY DEFINER RPC 만 호출한다.
-- · 실제 선생님 코드는 이 파일에 넣지 않는다. 적용 직후 SQL Editor 에서 UPDATE 로만 설정한다:
--     update public.att_settings set teacher_code = '...', updated_at = now() where id = 1;
--   (코드가 빈 값이면 _att_teacher_ok 가 항상 실패하므로, 코드를 넣기 전에는 선생님 화면이 잠긴다.)
-- · 모든 날짜·시각 판정은 한국 시간(Asia/Seoul) 기준이다.
-- · 다시 실행해도 안전하도록 create or replace / drop function if exists / on conflict 를 사용한다.
-- ============================================================================

create extension if not exists pgcrypto;

-- ---------------------------------------------------------------------------
-- 1. 테이블
-- ---------------------------------------------------------------------------

create table if not exists public.att_settings (
  id int primary key check (id = 1),
  teacher_code text not null default '',
  grace_minutes int not null default 1 check (grace_minutes between 0 and 60),
  updated_at timestamptz not null default now()
);

-- 설정 행(1개)만 만들어 둔다. teacher_code 는 빈 값(잠김)으로 시작하며,
-- 운영 코드는 적용 직후 SQL Editor 의 UPDATE 로만 넣는다(저장소에 남기지 않는다).
insert into public.att_settings (id, teacher_code, grace_minutes)
values (1, '', 1)
on conflict (id) do nothing;

-- 반: 요일은 0=일요일 ~ 6=토요일, 시각은 'HH:MM' (Asia/Seoul 기준 벽시계)
create table if not exists public.att_classes (
  id text primary key,
  name text not null check (char_length(btrim(name)) between 1 and 40),
  days int[] not null check (cardinality(days) > 0 and days <@ array[0, 1, 2, 3, 4, 5, 6]),
  start_time text not null check (start_time ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$'),
  end_time text not null check (end_time ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$'),
  created_at timestamptz not null default now(),
  constraint att_classes_time_order check (end_time > start_time)
);

-- 학생: 1단계에서는 학교명·주소·생년월일을 받지 않는다(출석에 필요 없음).
-- parent_phone / notif_consent 는 2단계 알림톡용 자리.
-- active=false 는 소프트 삭제(기록은 남기고 명단·월별표에서만 숨김, 되돌리기 가능).
create table if not exists public.att_students (
  id text primary key,
  name text not null check (char_length(btrim(name)) between 1 and 40),
  code text not null unique check (code ~ '^[0-9]{4}$'),
  class_id text not null references public.att_classes(id) on delete restrict,
  since date not null default ((now() at time zone 'Asia/Seoul')::date),
  active boolean not null default true,
  parent_phone text,
  notif_consent boolean not null default false,
  notif_consent_at timestamptz,
  created_at timestamptz not null default now()
);
create index if not exists att_students_class_idx on public.att_students(class_id);
create index if not exists att_students_active_idx on public.att_students(active);

-- 출석 기록: 학생·날짜마다 1행. status='' 이면 등원 시각으로 자동 판정(출석/지각/결석).
-- undo_token/undo_at/undo_prev 는 태블릿 '본인이 아니에요, 취소'용 30초 창 — 펀치 직전 상태를 보관한다.
create table if not exists public.att_logs (
  id bigserial primary key,
  student_id text not null references public.att_students(id) on delete cascade,
  att_date date not null,
  check_in text check (check_in is null or check_in ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$'),
  check_out text check (check_out is null or check_out ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$'),
  status text not null default '' check (status in ('', '출석', '지각', '결석')),
  note text not null default '' check (char_length(note) <= 200),
  recorded_by text not null default 'tablet' check (recorded_by in ('tablet', 'teacher')),
  undo_token text,
  undo_at timestamptz,
  undo_prev jsonb,
  updated_at timestamptz not null default now(),
  unique (student_id, att_date)
);
create index if not exists att_logs_date_idx on public.att_logs(att_date);
create unique index if not exists att_logs_undo_token_uidx on public.att_logs(undo_token) where undo_token is not null;

-- 알림 발송 기록: 2단계(카카오 알림톡·문자 대체)에서 채운다. 1단계에서는 비어 있다.
create table if not exists public.att_notif_logs (
  id bigserial primary key,
  log_id bigint references public.att_logs(id) on delete set null,
  kind text not null check (kind in ('in', 'out')),
  sent_at timestamptz not null default now(),
  result text not null
);

-- 연속 입력 제한 상태(버킷별 실패 횟수·창 시작·잠금 시각)
create table if not exists public.att_attempts (
  bucket text primary key,
  fails int not null default 0,
  window_started timestamptz not null default now(),
  locked_until timestamptz
);

-- ---------------------------------------------------------------------------
-- 2. 접근 차단: RLS 켜기(정책 0개) + anon/authenticated REVOKE
-- ---------------------------------------------------------------------------
alter table public.att_settings enable row level security;
alter table public.att_classes enable row level security;
alter table public.att_students enable row level security;
alter table public.att_logs enable row level security;
alter table public.att_notif_logs enable row level security;
alter table public.att_attempts enable row level security;

revoke all on public.att_settings, public.att_classes, public.att_students, public.att_logs, public.att_notif_logs, public.att_attempts
  from public, anon, authenticated;
revoke all on sequence public.att_logs_id_seq, public.att_notif_logs_id_seq from public, anon, authenticated;
grant all on public.att_settings, public.att_classes, public.att_students, public.att_logs, public.att_notif_logs, public.att_attempts
  to service_role;
grant usage, select on sequence public.att_logs_id_seq, public.att_notif_logs_id_seq to service_role;

-- ---------------------------------------------------------------------------
-- 3. 내부 도우미 함수 (anon/authenticated 에게 EXECUTE 를 주지 않는다)
-- ---------------------------------------------------------------------------

-- 요청 헤더에서 접속 IP 추출 (x-forwarded-for 첫 값 → x-real-ip → 'unknown')
create or replace function public._att_client_ip()
returns text language plpgsql stable set search_path = public, pg_temp as $$
declare
  v_hdrs jsonb;
  v_ip text;
begin
  begin
    v_hdrs := current_setting('request.headers', true)::jsonb;
  exception when others then
    v_hdrs := null;
  end;
  v_ip := btrim(split_part(coalesce(v_hdrs ->> 'x-forwarded-for', ''), ',', 1));
  if v_ip <> '' and char_length(v_ip) <= 64 then return v_ip; end if;
  v_ip := btrim(coalesce(v_hdrs ->> 'x-real-ip', ''));
  if v_ip <> '' and char_length(v_ip) <= 64 then return v_ip; end if;
  return 'unknown';
end $$;

-- 잠금 확인: 0 이면 통과, 양수면 남은 잠금 초. 1일 이상 지난 시도 기록은 여기서 정리한다.
create or replace function public._att_check_rate(p_bucket text, p_max int, p_window_sec int, p_lock_sec int)
returns int language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare
  v_lock timestamptz;
begin
  delete from public.att_attempts where window_started < now() - interval '1 day';
  select locked_until into v_lock from public.att_attempts where bucket = p_bucket;
  if v_lock is null then return 0; end if;
  if v_lock > now() then
    return greatest(1, ceil(extract(epoch from (v_lock - now())))::int);
  end if;
  return 0;
end $$;

-- 실패 1회 기록. 창(p_window_sec) 안의 실패가 p_max 번에 이르면 p_lock_sec 동안 잠근다.
-- 잠겼으면 남은 초를, 아니면 0 을 돌려준다.
create or replace function public._att_record_fail(p_bucket text, p_max int, p_window_sec int, p_lock_sec int)
returns int language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare
  a public.att_attempts%rowtype;
  v_fails int;
begin
  select * into a from public.att_attempts where bucket = p_bucket for update;
  if a.bucket is null then
    v_fails := 1;
    insert into public.att_attempts(bucket, fails, window_started, locked_until)
    values (p_bucket, v_fails, now(),
            case when v_fails >= p_max then now() + make_interval(secs => p_lock_sec) else null end)
    returning * into a;
  elsif a.window_started < now() - make_interval(secs => p_window_sec)
        or (a.locked_until is not null and a.locked_until <= now()) then
    v_fails := 1;
    update public.att_attempts
       set fails = v_fails,
           window_started = now(),
           locked_until = case when v_fails >= p_max then now() + make_interval(secs => p_lock_sec) else null end
     where bucket = p_bucket
    returning * into a;
  else
    v_fails := a.fails + 1;
    update public.att_attempts
       set fails = v_fails,
           locked_until = case when v_fails >= p_max then now() + make_interval(secs => p_lock_sec) else a.locked_until end
     where bucket = p_bucket
    returning * into a;
  end if;
  if a.locked_until is not null and a.locked_until > now() then
    return greatest(1, ceil(extract(epoch from (a.locked_until - now())))::int);
  end if;
  return 0;
end $$;

-- 성공 시 해당 버킷의 실패 횟수를 지운다.
create or replace function public._att_clear_fail(p_bucket text)
returns void language sql volatile security definer set search_path = public, pg_temp as $$
  delete from public.att_attempts where bucket = p_bucket;
$$;

-- 선생님 코드 확인: IP 버킷(10회/60초 → 60초 잠금) + 전역 버킷(25회/60초 → 60초 잠금).
-- 실패 기록이 롤백되지 않도록 예외를 던지지 않고 JSON 으로 결과를 돌려준다:
--   {ok:true} | {ok:false, error:'UNAUTHORIZED'} | {ok:false, error:'LOCKED', retry_after:N}
create or replace function public._att_teacher_ok(p_code text)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare
  c text := upper(btrim(coalesce(p_code, '')));
  v_ip_bucket text := 'teacher:ip:' || public._att_client_ip();
  v_gl_bucket text := 'global:att_teacher';
  v_wait int;
  v_real text;
begin
  if c = '' or char_length(c) > 128 then
    return jsonb_build_object('ok', false, 'error', 'UNAUTHORIZED', 'msg', '선생님 코드가 맞지 않아요.');
  end if;

  v_wait := greatest(
    public._att_check_rate(v_ip_bucket, 10, 60, 60),
    public._att_check_rate(v_gl_bucket, 25, 60, 60)
  );
  if v_wait > 0 then
    return jsonb_build_object('ok', false, 'error', 'LOCKED', 'retry_after', v_wait,
                              'msg', '시도가 너무 많아요. ' || v_wait || '초 뒤에 다시 시도해 주세요.');
  end if;

  select btrim(teacher_code) into v_real from public.att_settings where id = 1;
  if v_real is not null and char_length(v_real) >= 8 and upper(v_real) = c then
    perform public._att_clear_fail(v_ip_bucket);
    return jsonb_build_object('ok', true);
  end if;

  v_wait := greatest(
    public._att_record_fail(v_ip_bucket, 10, 60, 60),
    public._att_record_fail(v_gl_bucket, 25, 60, 60)
  );
  if v_wait > 0 then
    return jsonb_build_object('ok', false, 'error', 'LOCKED', 'retry_after', v_wait,
                              'msg', '시도가 너무 많아요. ' || v_wait || '초 뒤에 다시 시도해 주세요.');
  end if;
  return jsonb_build_object('ok', false, 'error', 'UNAUTHORIZED', 'msg', '선생님 코드가 맞지 않아요.');
end $$;

-- ---------------------------------------------------------------------------
-- 4. 학생 태블릿 RPC (로그인 없이 부를 수 있지만 학생 명단·번호는 절대 내려보내지 않는다)
-- ---------------------------------------------------------------------------

-- 오늘(KST) 날짜·시각과 오늘 수업의 반 이름·시작/끝 시각만 돌려준다. 학생 이름·번호 없음.
create or replace function public.att_kiosk_info()
returns jsonb language plpgsql stable security definer set search_path = public, pg_temp as $$
declare
  v_today date := (now() at time zone 'Asia/Seoul')::date;
  v_time text := to_char(now() at time zone 'Asia/Seoul', 'HH24:MI');
  v_dow int := extract(dow from (now() at time zone 'Asia/Seoul')::date)::int;
  v_classes jsonb;
begin
  select coalesce(
           jsonb_agg(jsonb_build_object('name', c.name, 'start', c.start_time, 'end', c.end_time)
                     order by c.start_time, c.name),
           '[]'::jsonb)
    into v_classes
    from public.att_classes c
   where c.days @> array[v_dow];
  return jsonb_build_object(
    'today', to_char(v_today, 'YYYY-MM-DD'),
    'time', v_time,
    'classes', v_classes
  );
end $$;

-- 태블릿 등원('in')/하원('out') 찍기.
--   · 4자리 번호 형식 검사 → IP(5회/60초 → 30초 잠금) + 전역(20회/60초 → 60초 잠금) 제한
--   · 활성 학생을 번호로 찾고(없으면 실패 기록 후 NOT_FOUND), 오늘(KST) 기록을 확인해
--     이미 등원/등원 없음/이미 하원을 막고, att_logs 를 넣거나 고친다.
--   · 지각 판정: 수업일(등록일 이후 + 오늘 요일이 반 수업 요일)이고, 등원 시각이
--     '시작 시각 + (grace_minutes - 1)분' 보다 늦으면 지각. (grace_minutes=1 이면 시작 시각을 넘기면 지각)
--   · 30초 동안만 유효한 undo_token 과 직전 상태(undo_prev)를 함께 저장해 취소에 대비한다.
create or replace function public.att_kiosk_punch(p_code text, p_dir text)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare
  v_code text := btrim(coalesce(p_code, ''));
  v_dir text := lower(btrim(coalesce(p_dir, '')));
  v_ip_bucket text := 'kiosk:ip:' || public._att_client_ip();
  v_gl_bucket text := 'global:att_kiosk';
  v_wait int;
  v_today date := (now() at time zone 'Asia/Seoul')::date;
  v_now text := to_char(now() at time zone 'Asia/Seoul', 'HH24:MI');
  v_dow int := extract(dow from (now() at time zone 'Asia/Seoul')::date)::int;
  v_stu public.att_students%rowtype;
  v_cls public.att_classes%rowtype;
  v_log public.att_logs%rowtype;
  v_has_log boolean := false;
  v_is_scheduled boolean := false;
  v_is_late boolean := false;
  v_grace int := 1;
  v_token text;
  v_prev jsonb;
  v_prev_obj jsonb;
begin
  if v_dir not in ('in', 'out') then
    return jsonb_build_object('ok', false, 'code', 'BAD_DIR', 'msg', '등원 또는 하원을 골라 주세요.');
  end if;
  if v_code !~ '^[0-9]{4}$' then
    return jsonb_build_object('ok', false, 'code', 'BAD_CODE', 'msg', '번호 4자리를 모두 눌러 주세요');
  end if;

  v_wait := greatest(
    public._att_check_rate(v_ip_bucket, 5, 60, 30),
    public._att_check_rate(v_gl_bucket, 20, 60, 60)
  );
  if v_wait > 0 then
    return jsonb_build_object('ok', false, 'code', 'LOCKED', 'retry_after', v_wait,
                              'msg', '잠시 후 다시 눌러 주세요. (' || v_wait || '초)');
  end if;

  select * into v_stu from public.att_students where code = v_code and active = true limit 1;
  if v_stu.id is null then
    v_wait := greatest(
      public._att_record_fail(v_ip_bucket, 5, 60, 30),
      public._att_record_fail(v_gl_bucket, 20, 60, 60)
    );
    if v_wait > 0 then
      return jsonb_build_object('ok', false, 'code', 'LOCKED', 'retry_after', v_wait,
                                'msg', '번호를 여러 번 잘못 눌렀어요. ' || v_wait || '초 뒤에 다시 눌러 주세요.');
    end if;
    return jsonb_build_object('ok', false, 'code', 'NOT_FOUND',
                              'msg', '등록되지 않은 번호예요. 다시 누르거나 선생님께 말해 주세요.');
  end if;

  select * into v_cls from public.att_classes where id = v_stu.class_id;
  select grace_minutes into v_grace from public.att_settings where id = 1;
  v_grace := coalesce(v_grace, 1);
  v_is_scheduled := (v_today >= v_stu.since)
                    and coalesce(v_cls.days @> array[v_dow], false);

  select * into v_log from public.att_logs where student_id = v_stu.id and att_date = v_today for update;
  v_has_log := (v_log.id is not null);

  if v_dir = 'in' then
    if v_has_log and v_log.check_in is not null then
      return jsonb_build_object('ok', false, 'code', 'ALREADY_IN',
                                'msg', v_stu.name || ', 이미 ' || v_log.check_in || '에 등원했어요.');
    end if;
  else
    if not v_has_log or v_log.check_in is null then
      return jsonb_build_object('ok', false, 'code', 'NO_IN', 'msg', '등원 기록이 없어요. 선생님께 말해 주세요.');
    end if;
    if v_log.check_out is not null then
      return jsonb_build_object('ok', false, 'code', 'ALREADY_OUT',
                                'msg', v_stu.name || ', 이미 ' || v_log.check_out || '에 하원했어요.');
    end if;
  end if;

  if v_dir = 'in' then
    v_is_late := v_is_scheduled
      and (split_part(v_now, ':', 1)::int * 60 + split_part(v_now, ':', 2)::int)
          > (split_part(v_cls.start_time, ':', 1)::int * 60 + split_part(v_cls.start_time, ':', 2)::int)
            + greatest(v_grace - 1, 0);
  end if;

  -- 128비트 난수 토큰(32자 hex). pgcrypto(extensions 스키마)에 기대지 않고 코어 함수 gen_random_uuid() 를 쓴다.
  v_token := replace(gen_random_uuid()::text, '-', '');

  if v_has_log then
    v_prev := jsonb_build_object('existed', true, 'in', v_log.check_in, 'out', v_log.check_out,
                                 'status', v_log.status, 'note', v_log.note);
    if v_dir = 'in' then
      update public.att_logs
         set check_in = v_now, status = '', recorded_by = 'tablet',
             undo_token = v_token, undo_at = now(), undo_prev = v_prev, updated_at = now()
       where id = v_log.id
      returning * into v_log;
    else
      update public.att_logs
         set check_out = v_now, recorded_by = 'tablet',
             undo_token = v_token, undo_at = now(), undo_prev = v_prev, updated_at = now()
       where id = v_log.id
      returning * into v_log;
    end if;
  else
    v_prev := jsonb_build_object('existed', false);
    insert into public.att_logs (student_id, att_date, check_in, check_out, status, note, recorded_by,
                                 undo_token, undo_at, undo_prev, updated_at)
    values (v_stu.id, v_today,
            case when v_dir = 'in' then v_now end,
            case when v_dir = 'out' then v_now end,
            '', '', 'tablet', v_token, now(), v_prev, now())
    returning * into v_log;
  end if;

  v_prev_obj := coalesce(v_log.undo_prev, '{}'::jsonb);

  return jsonb_build_object(
    'ok', true,
    'student_name', v_stu.name,
    'class_name', coalesce(v_cls.name, ''),
    'class_start', coalesce(v_cls.start_time, ''),
    'class_end', coalesce(v_cls.end_time, ''),
    'is_scheduled', coalesce(v_is_scheduled, false),
    'dir', v_dir,
    'time', v_now,
    'is_late', coalesce(v_is_late, false),
    'log_id', v_log.id,
    'prev_in', v_prev_obj -> 'in',
    'prev_out', v_prev_obj -> 'out',
    'prev_status', v_prev_obj -> 'status',
    'undo_token', v_token
  );
end $$;

-- '본인이 아니에요, 취소': undo_token 이 맞고 찍은 지 30초 안일 때만 직전 상태로 되돌린다.
--   · 직전 행이 없었으면(새로 만든 행) 그 행을 지운다.
--   · 직전 행이 있었으면 등원/하원 시각·상태·메모를 그대로 되돌린다.
create or replace function public.att_kiosk_undo(p_undo_token text)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare
  v_token text := btrim(coalesce(p_undo_token, ''));
  v_log public.att_logs%rowtype;
  v_prev jsonb;
  v_name text := '';
  v_dir text := 'in';
  v_existed boolean;
begin
  if v_token = '' or char_length(v_token) > 64 then
    return jsonb_build_object('ok', false, 'code', 'BAD_TOKEN', 'msg', '취소할 기록을 찾지 못했어요.');
  end if;

  select * into v_log from public.att_logs where undo_token = v_token for update;
  if v_log.id is null then
    return jsonb_build_object('ok', false, 'code', 'NOT_FOUND', 'msg', '취소할 기록을 찾지 못했어요.');
  end if;
  if v_log.undo_at is null or v_log.undo_at < now() - interval '30 seconds' then
    return jsonb_build_object('ok', false, 'code', 'EXPIRED',
                              'msg', '취소할 수 있는 시간이 지났어요. 선생님께 말해 주세요.');
  end if;

  select name into v_name from public.att_students where id = v_log.student_id;
  v_prev := coalesce(v_log.undo_prev, jsonb_build_object('existed', false));
  v_existed := coalesce((v_prev ->> 'existed')::boolean, false);
  if coalesce(v_prev ->> 'out', '') <> coalesce(v_log.check_out, '') then
    v_dir := 'out';
  end if;

  if not v_existed then
    delete from public.att_logs where id = v_log.id;
  else
    update public.att_logs
       set check_in = v_prev ->> 'in',
           check_out = v_prev ->> 'out',
           status = coalesce(v_prev ->> 'status', ''),
           note = coalesce(v_prev ->> 'note', ''),
           undo_token = null, undo_at = null, undo_prev = null,
           updated_at = now()
     where id = v_log.id;
  end if;

  return jsonb_build_object('ok', true, 'student_name', coalesce(v_name, ''), 'dir', v_dir, 'restored', v_existed);
end $$;

-- ---------------------------------------------------------------------------
-- 5. 선생님 RPC (모두 p_teacher_code 필수 · 위 제한 적용)
-- ---------------------------------------------------------------------------

create or replace function public.att_teacher_login(p_teacher_code text)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare
  v_ok jsonb;
  v_grace int;
begin
  v_ok := public._att_teacher_ok(p_teacher_code);
  if not coalesce((v_ok ->> 'ok')::boolean, false) then return v_ok; end if;
  select grace_minutes into v_grace from public.att_settings where id = 1;
  return jsonb_build_object('ok', true, 'grace_minutes', coalesce(v_grace, 1));
end $$;

-- 반·학생·요청한 달(YYYY-MM)의 출석 기록을 한 번에 내려준다.
create or replace function public.att_teacher_snapshot(p_teacher_code text, p_ym text)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare
  v_ok jsonb;
  v_ym text := btrim(coalesce(p_ym, ''));
  v_from date;
  v_to date;
  v_today date := (now() at time zone 'Asia/Seoul')::date;
  v_grace int;
  v_classes jsonb;
  v_students jsonb;
  v_logs jsonb;
begin
  v_ok := public._att_teacher_ok(p_teacher_code);
  if not coalesce((v_ok ->> 'ok')::boolean, false) then return v_ok; end if;

  if v_ym !~ '^[0-9]{4}-(0[1-9]|1[0-2])$' then
    return jsonb_build_object('ok', false, 'error', 'VALIDATION', 'msg', '월 형식이 올바르지 않아요.');
  end if;
  v_from := (v_ym || '-01')::date;
  v_to := (v_from + interval '1 month - 1 day')::date;

  select grace_minutes into v_grace from public.att_settings where id = 1;

  select coalesce(
           jsonb_agg(jsonb_build_object('id', c.id, 'name', c.name, 'days', to_jsonb(c.days),
                                        'start', c.start_time, 'end', c.end_time)
                     order by c.start_time, c.name),
           '[]'::jsonb)
    into v_classes
    from public.att_classes c;

  select coalesce(
           jsonb_agg(jsonb_build_object('id', s.id, 'name', s.name, 'code', s.code, 'cls', s.class_id,
                                        'since', to_char(s.since, 'YYYY-MM-DD'))
                     order by s.name),
           '[]'::jsonb)
    into v_students
    from public.att_students s
   where s.active = true;

  select coalesce(
           jsonb_agg(jsonb_build_object('id', l.id, 'student_id', l.student_id,
                                        'date', to_char(l.att_date, 'YYYY-MM-DD'),
                                        'in', l.check_in, 'out', l.check_out, 'status', l.status,
                                        'note', l.note, 'recorded_by', l.recorded_by)
                     order by l.att_date, l.id),
           '[]'::jsonb)
    into v_logs
    from public.att_logs l
    join public.att_students s on s.id = l.student_id
   where l.att_date between v_from and v_to
     and s.active = true;

  return jsonb_build_object(
    'ok', true,
    'ym', v_ym,
    'today', to_char(v_today, 'YYYY-MM-DD'),
    'time', to_char(now() at time zone 'Asia/Seoul', 'HH24:MI'),
    'grace_minutes', coalesce(v_grace, 1),
    'classes', v_classes,
    'students', v_students,
    'logs', v_logs
  );
end $$;

-- 반 추가(p_id 없음) / 반 수정(p_id 있음) / 삭제 되돌리기(같은 p_id 로 다시 저장)
create or replace function public.att_save_class(p_teacher_code text, p_id text, p_name text,
                                                 p_days int[], p_start text, p_end text)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare
  v_ok jsonb;
  v_id text := nullif(btrim(coalesce(p_id, '')), '');
  v_name text := btrim(coalesce(p_name, ''));
  v_days int[];
  v_start text := btrim(coalesce(p_start, ''));
  v_end text := btrim(coalesce(p_end, ''));
  v_c public.att_classes%rowtype;
begin
  v_ok := public._att_teacher_ok(p_teacher_code);
  if not coalesce((v_ok ->> 'ok')::boolean, false) then return v_ok; end if;

  if char_length(v_name) < 1 or char_length(v_name) > 40 then
    return jsonb_build_object('ok', false, 'error', 'VALIDATION', 'msg', '반 이름을 1~40자로 넣어 주세요.');
  end if;
  select array(select distinct d from unnest(coalesce(p_days, '{}'::int[])) as t(d) order by d) into v_days;
  if coalesce(cardinality(v_days), 0) = 0 then
    return jsonb_build_object('ok', false, 'error', 'VALIDATION', 'msg', '수업 요일을 하나 이상 골라 주세요.');
  end if;
  if exists (select 1 from unnest(v_days) as t(d) where d < 0 or d > 6) then
    return jsonb_build_object('ok', false, 'error', 'VALIDATION', 'msg', '수업 요일 값이 올바르지 않아요.');
  end if;
  if v_start !~ '^([01][0-9]|2[0-3]):[0-5][0-9]$' or v_end !~ '^([01][0-9]|2[0-3]):[0-5][0-9]$' then
    return jsonb_build_object('ok', false, 'error', 'VALIDATION', 'msg', '시작·끝 시각을 넣어 주세요.');
  end if;
  if v_end <= v_start then
    return jsonb_build_object('ok', false, 'error', 'VALIDATION', 'msg', '끝나는 시각이 시작 시각보다 늦어야 해요.');
  end if;
  if v_id is null then
    v_id := 'c' || substr(replace(gen_random_uuid()::text, '-', ''), 1, 16);
  end if;

  insert into public.att_classes(id, name, days, start_time, end_time)
  values (v_id, v_name, v_days, v_start, v_end)
  on conflict (id) do update
    set name = excluded.name, days = excluded.days,
        start_time = excluded.start_time, end_time = excluded.end_time
  returning * into v_c;

  return jsonb_build_object('ok', true, 'class', jsonb_build_object(
    'id', v_c.id, 'name', v_c.name, 'days', to_jsonb(v_c.days), 'start', v_c.start_time, 'end', v_c.end_time));
end $$;

create or replace function public.att_delete_class(p_teacher_code text, p_id text)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare
  v_ok jsonb;
  v_id text := btrim(coalesce(p_id, ''));
  v_c public.att_classes%rowtype;
begin
  v_ok := public._att_teacher_ok(p_teacher_code);
  if not coalesce((v_ok ->> 'ok')::boolean, false) then return v_ok; end if;

  select * into v_c from public.att_classes where id = v_id;
  if v_c.id is null then
    return jsonb_build_object('ok', false, 'error', 'NOT_FOUND', 'msg', '반을 찾지 못했어요.');
  end if;
  if exists (select 1 from public.att_students where class_id = v_id and active = true) then
    return jsonb_build_object('ok', false, 'error', 'IN_USE',
                              'msg', '학생이 있는 반은 삭제할 수 없어요. 학생을 먼저 다른 반으로 옮겨 주세요.');
  end if;
  if exists (select 1 from public.att_students where class_id = v_id) then
    return jsonb_build_object('ok', false, 'error', 'IN_USE', 'msg', '삭제한 학생 기록이 남아 있는 반은 삭제할 수 없어요.');
  end if;

  delete from public.att_classes where id = v_id;
  return jsonb_build_object('ok', true, 'class', jsonb_build_object(
    'id', v_c.id, 'name', v_c.name, 'days', to_jsonb(v_c.days), 'start', v_c.start_time, 'end', v_c.end_time));
end $$;

-- 학생 여러 명 한 번에 추가: 이름 목록을 받아 겹치지 않는 4자리 번호를 자동으로 정해 준다.
create or replace function public.att_add_students_bulk(p_teacher_code text, p_names text[], p_class_id text)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare
  v_ok jsonb;
  v_cls text := btrim(coalesce(p_class_id, ''));
  v_names text[];
  v_name text;
  v_try text;
  v_today date := (now() at time zone 'Asia/Seoul')::date;
  v_new_id text;
  v_new_name text;
  v_new_code text;
  v_created jsonb := '[]'::jsonb;
  v_count int;
  v_done boolean;
  i int;
  attempt int;
begin
  v_ok := public._att_teacher_ok(p_teacher_code);
  if not coalesce((v_ok ->> 'ok')::boolean, false) then return v_ok; end if;

  if not exists (select 1 from public.att_classes where id = v_cls) then
    return jsonb_build_object('ok', false, 'error', 'VALIDATION', 'msg', '반을 먼저 골라 주세요.');
  end if;

  select array(select btrim(x) from unnest(coalesce(p_names, '{}'::text[])) as t(x)
                where btrim(coalesce(x, '')) <> '')
    into v_names;
  v_count := coalesce(cardinality(v_names), 0);
  if v_count = 0 then
    return jsonb_build_object('ok', false, 'error', 'VALIDATION', 'msg', '이름을 한 명 이상 넣어 주세요.');
  end if;
  if v_count > 80 then
    return jsonb_build_object('ok', false, 'error', 'VALIDATION', 'msg', '한 번에 80명까지 추가할 수 있어요.');
  end if;

  for i in 1..v_count loop
    v_name := left(v_names[i], 40);
    v_done := false;
    for attempt in 1..300 loop
      v_try := (1000 + floor(random() * 9000))::int::text;
      if exists (select 1 from public.att_students where code = v_try) then
        continue;
      end if;
      begin
        v_new_id := 's' || substr(replace(gen_random_uuid()::text, '-', ''), 1, 16);
        insert into public.att_students(id, name, code, class_id, since, active)
        values (v_new_id, v_name, v_try, v_cls, v_today, true)
        returning id, name, code into v_new_id, v_new_name, v_new_code;
        v_created := v_created || jsonb_build_array(jsonb_build_object(
          'id', v_new_id, 'name', v_new_name, 'code', v_new_code, 'cls', v_cls,
          'since', to_char(v_today, 'YYYY-MM-DD')));
        v_done := true;
        exit;
      exception when unique_violation then
        v_done := false;
      end;
    end loop;
    if not v_done then
      raise exception 'ATT_CODE_SPACE_EXHAUSTED';
    end if;
  end loop;

  return jsonb_build_object('ok', true, 'students', v_created);
end $$;

-- 학생 추가(p_id 없음) / 수정(p_id 있음). 번호 4자리 형식·중복을 검사한다.
create or replace function public.att_save_student(p_teacher_code text, p_id text, p_name text,
                                                   p_code text, p_class_id text, p_since date)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare
  v_ok jsonb;
  v_id text := nullif(btrim(coalesce(p_id, '')), '');
  v_name text := btrim(coalesce(p_name, ''));
  v_code text := btrim(coalesce(p_code, ''));
  v_cls text := btrim(coalesce(p_class_id, ''));
  v_today date := (now() at time zone 'Asia/Seoul')::date;
  v_since date := coalesce(p_since, v_today);
  v_other public.att_students%rowtype;
  v_s public.att_students%rowtype;
begin
  v_ok := public._att_teacher_ok(p_teacher_code);
  if not coalesce((v_ok ->> 'ok')::boolean, false) then return v_ok; end if;

  if char_length(v_name) < 1 or char_length(v_name) > 40 then
    return jsonb_build_object('ok', false, 'error', 'VALIDATION', 'msg', '이름을 1~40자로 넣어 주세요.');
  end if;
  if v_code !~ '^[0-9]{4}$' then
    return jsonb_build_object('ok', false, 'error', 'VALIDATION', 'msg', '번호는 숫자 4자리여야 해요.');
  end if;
  if not exists (select 1 from public.att_classes where id = v_cls) then
    return jsonb_build_object('ok', false, 'error', 'VALIDATION', 'msg', '반을 골라 주세요.');
  end if;
  if v_since > v_today then
    return jsonb_build_object('ok', false, 'error', 'VALIDATION', 'msg', '등록일은 오늘 이후일 수 없어요.');
  end if;
  if v_since < date '2000-01-01' then
    return jsonb_build_object('ok', false, 'error', 'VALIDATION', 'msg', '등록일이 너무 예전이에요.');
  end if;

  select * into v_other from public.att_students
   where code = v_code and id <> coalesce(v_id, '') limit 1;
  if v_other.id is not null then
    return jsonb_build_object('ok', false, 'error', 'CODE_TAKEN', 'msg', v_other.name || ' 학생이 쓰는 번호예요.');
  end if;

  if v_id is null then
    v_id := 's' || substr(replace(gen_random_uuid()::text, '-', ''), 1, 16);
    insert into public.att_students(id, name, code, class_id, since, active)
    values (v_id, v_name, v_code, v_cls, v_since, true)
    returning * into v_s;
  else
    update public.att_students
       set name = v_name, code = v_code, class_id = v_cls, since = v_since
     where id = v_id
    returning * into v_s;
    if v_s.id is null then
      return jsonb_build_object('ok', false, 'error', 'NOT_FOUND', 'msg', '학생을 찾지 못했어요.');
    end if;
  end if;

  return jsonb_build_object('ok', true, 'student', jsonb_build_object(
    'id', v_s.id, 'name', v_s.name, 'code', v_s.code, 'cls', v_s.class_id,
    'since', to_char(v_s.since, 'YYYY-MM-DD'), 'active', v_s.active));
end $$;

-- 학생 삭제 = soft delete(active=false). 기록은 남아 있고 att_restore_student 로 되돌린다.
create or replace function public.att_delete_student(p_teacher_code text, p_id text)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare
  v_ok jsonb;
  v_id text := btrim(coalesce(p_id, ''));
  v_s public.att_students%rowtype;
begin
  v_ok := public._att_teacher_ok(p_teacher_code);
  if not coalesce((v_ok ->> 'ok')::boolean, false) then return v_ok; end if;

  update public.att_students set active = false where id = v_id and active = true returning * into v_s;
  if v_s.id is null then
    return jsonb_build_object('ok', false, 'error', 'NOT_FOUND', 'msg', '학생을 찾지 못했어요.');
  end if;
  return jsonb_build_object('ok', true, 'student', jsonb_build_object(
    'id', v_s.id, 'name', v_s.name, 'code', v_s.code, 'cls', v_s.class_id,
    'since', to_char(v_s.since, 'YYYY-MM-DD'), 'active', v_s.active));
end $$;

create or replace function public.att_restore_student(p_teacher_code text, p_id text)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare
  v_ok jsonb;
  v_id text := btrim(coalesce(p_id, ''));
  v_s public.att_students%rowtype;
begin
  v_ok := public._att_teacher_ok(p_teacher_code);
  if not coalesce((v_ok ->> 'ok')::boolean, false) then return v_ok; end if;

  update public.att_students set active = true where id = v_id and active = false returning * into v_s;
  if v_s.id is null then
    return jsonb_build_object('ok', false, 'error', 'NOT_FOUND', 'msg', '되돌릴 학생을 찾지 못했어요.');
  end if;
  return jsonb_build_object('ok', true, 'student', jsonb_build_object(
    'id', v_s.id, 'name', v_s.name, 'code', v_s.code, 'cls', v_s.class_id,
    'since', to_char(v_s.since, 'YYYY-MM-DD'), 'active', v_s.active));
end $$;

-- 선생님 기록 수정/등원·하원 대신 찍기/기록 지우기(모든 값이 비면 행 삭제).
-- 하원만 있거나 하원이 등원보다 빠르면 저장을 막는다.
create or replace function public.att_save_log(p_teacher_code text, p_student_id text, p_date date,
                                               p_in text, p_out text, p_status text, p_note text)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare
  v_ok jsonb;
  v_sid text := btrim(coalesce(p_student_id, ''));
  v_in text := nullif(btrim(coalesce(p_in, '')), '');
  v_out text := nullif(btrim(coalesce(p_out, '')), '');
  v_status text := btrim(coalesce(p_status, ''));
  v_note text := btrim(coalesce(p_note, ''));
  v_today date := (now() at time zone 'Asia/Seoul')::date;
  v_log public.att_logs%rowtype;
begin
  v_ok := public._att_teacher_ok(p_teacher_code);
  if not coalesce((v_ok ->> 'ok')::boolean, false) then return v_ok; end if;

  if not exists (select 1 from public.att_students where id = v_sid) then
    return jsonb_build_object('ok', false, 'error', 'NOT_FOUND', 'msg', '학생을 찾지 못했어요.');
  end if;
  if p_date is null then
    return jsonb_build_object('ok', false, 'error', 'VALIDATION', 'msg', '날짜가 필요해요.');
  end if;
  if p_date > v_today then
    return jsonb_build_object('ok', false, 'error', 'VALIDATION', 'msg', '아직 오지 않은 날짜의 기록은 넣을 수 없어요.');
  end if;
  if p_date < date '2000-01-01' then
    return jsonb_build_object('ok', false, 'error', 'VALIDATION', 'msg', '날짜가 올바르지 않아요.');
  end if;
  if v_in is not null and v_in !~ '^([01][0-9]|2[0-3]):[0-5][0-9]$' then
    return jsonb_build_object('ok', false, 'error', 'VALIDATION', 'msg', '등원 시각이 올바르지 않아요.');
  end if;
  if v_out is not null and v_out !~ '^([01][0-9]|2[0-3]):[0-5][0-9]$' then
    return jsonb_build_object('ok', false, 'error', 'VALIDATION', 'msg', '하원 시각이 올바르지 않아요.');
  end if;
  if v_status not in ('', '출석', '지각', '결석') then
    return jsonb_build_object('ok', false, 'error', 'VALIDATION', 'msg', '상태 값이 올바르지 않아요.');
  end if;
  if char_length(v_note) > 200 then
    return jsonb_build_object('ok', false, 'error', 'VALIDATION', 'msg', '메모는 200자까지 넣을 수 있어요.');
  end if;
  if v_out is not null and v_in is null then
    return jsonb_build_object('ok', false, 'error', 'VALIDATION', 'msg', '하원 시각만 있어요. 등원 시각도 넣어 주세요.');
  end if;
  if v_out is not null and v_in is not null and v_out < v_in then
    return jsonb_build_object('ok', false, 'error', 'VALIDATION', 'msg', '하원 시각이 등원 시각보다 빨라요.');
  end if;

  if v_in is null and v_out is null and v_status = '' and v_note = '' then
    delete from public.att_logs where student_id = v_sid and att_date = p_date;
    return jsonb_build_object('ok', true, 'deleted', true, 'student_id', v_sid, 'date', to_char(p_date, 'YYYY-MM-DD'));
  end if;

  insert into public.att_logs (student_id, att_date, check_in, check_out, status, note, recorded_by,
                               undo_token, undo_at, undo_prev, updated_at)
  values (v_sid, p_date, v_in, v_out, v_status, v_note, 'teacher', null, null, null, now())
  on conflict (student_id, att_date) do update
    set check_in = excluded.check_in, check_out = excluded.check_out,
        status = excluded.status, note = excluded.note, recorded_by = 'teacher',
        undo_token = null, undo_at = null, undo_prev = null, updated_at = now()
  returning * into v_log;

  return jsonb_build_object('ok', true, 'deleted', false, 'log', jsonb_build_object(
    'student_id', v_log.student_id, 'date', to_char(v_log.att_date, 'YYYY-MM-DD'),
    'in', v_log.check_in, 'out', v_log.check_out, 'status', v_log.status,
    'note', v_log.note, 'recorded_by', v_log.recorded_by));
end $$;

-- 설정: 지각 여유 시간(0~60분), 새 선생님 코드(선택, 8자 이상·공백 없음)
create or replace function public.att_set_settings(p_teacher_code text, p_grace_minutes int,
                                                   p_new_teacher_code text default null)
returns jsonb language plpgsql volatile security definer set search_path = public, pg_temp as $$
declare
  v_ok jsonb;
  v_grace int;
  v_new text := nullif(btrim(coalesce(p_new_teacher_code, '')), '');
begin
  v_ok := public._att_teacher_ok(p_teacher_code);
  if not coalesce((v_ok ->> 'ok')::boolean, false) then return v_ok; end if;

  select grace_minutes into v_grace from public.att_settings where id = 1;
  v_grace := coalesce(p_grace_minutes, v_grace, 1);
  if v_grace < 0 or v_grace > 60 then
    return jsonb_build_object('ok', false, 'error', 'VALIDATION', 'msg', '지각 여유 시간은 0~60분 사이여야 해요.');
  end if;
  if v_new is not null then
    if char_length(v_new) < 8 then
      return jsonb_build_object('ok', false, 'error', 'VALIDATION', 'msg', '새 선생님 코드는 8자 이상이어야 해요.');
    end if;
    if char_length(v_new) > 64 then
      return jsonb_build_object('ok', false, 'error', 'VALIDATION', 'msg', '새 선생님 코드는 64자까지 넣을 수 있어요.');
    end if;
    if v_new ~ '\s' then
      return jsonb_build_object('ok', false, 'error', 'VALIDATION', 'msg', '새 선생님 코드에는 공백을 넣을 수 없어요.');
    end if;
  end if;

  insert into public.att_settings (id, teacher_code, grace_minutes, updated_at)
  values (1, coalesce(v_new, ''), v_grace, now())
  on conflict (id) do update
    set grace_minutes = excluded.grace_minutes,
        teacher_code = coalesce(v_new, public.att_settings.teacher_code),
        updated_at = now();

  return jsonb_build_object('ok', true, 'grace_minutes', v_grace, 'teacher_code_changed', v_new is not null);
end $$;

-- ---------------------------------------------------------------------------
-- 6. 함수 권한: 내부 도우미는 막고, 브라우저가 부를 RPC 만 anon/authenticated 에게 EXECUTE
-- ---------------------------------------------------------------------------
revoke all on function public._att_client_ip() from public, anon, authenticated;
revoke all on function public._att_check_rate(text, int, int, int) from public, anon, authenticated;
revoke all on function public._att_record_fail(text, int, int, int) from public, anon, authenticated;
revoke all on function public._att_clear_fail(text) from public, anon, authenticated;
revoke all on function public._att_teacher_ok(text) from public, anon, authenticated;

revoke all on function public.att_kiosk_info() from public, anon, authenticated;
revoke all on function public.att_kiosk_punch(text, text) from public, anon, authenticated;
revoke all on function public.att_kiosk_undo(text) from public, anon, authenticated;
revoke all on function public.att_teacher_login(text) from public, anon, authenticated;
revoke all on function public.att_teacher_snapshot(text, text) from public, anon, authenticated;
revoke all on function public.att_save_class(text, text, text, int[], text, text) from public, anon, authenticated;
revoke all on function public.att_delete_class(text, text) from public, anon, authenticated;
revoke all on function public.att_add_students_bulk(text, text[], text) from public, anon, authenticated;
revoke all on function public.att_save_student(text, text, text, text, text, date) from public, anon, authenticated;
revoke all on function public.att_delete_student(text, text) from public, anon, authenticated;
revoke all on function public.att_restore_student(text, text) from public, anon, authenticated;
revoke all on function public.att_save_log(text, text, date, text, text, text, text) from public, anon, authenticated;
revoke all on function public.att_set_settings(text, int, text) from public, anon, authenticated;

grant execute on function public.att_kiosk_info() to anon, authenticated;
grant execute on function public.att_kiosk_punch(text, text) to anon, authenticated;
grant execute on function public.att_kiosk_undo(text) to anon, authenticated;
grant execute on function public.att_teacher_login(text) to anon, authenticated;
grant execute on function public.att_teacher_snapshot(text, text) to anon, authenticated;
grant execute on function public.att_save_class(text, text, text, int[], text, text) to anon, authenticated;
grant execute on function public.att_delete_class(text, text) to anon, authenticated;
grant execute on function public.att_add_students_bulk(text, text[], text) to anon, authenticated;
grant execute on function public.att_save_student(text, text, text, text, text, date) to anon, authenticated;
grant execute on function public.att_delete_student(text, text) to anon, authenticated;
grant execute on function public.att_restore_student(text, text) to anon, authenticated;
grant execute on function public.att_save_log(text, text, date, text, text, text, text) to anon, authenticated;
grant execute on function public.att_set_settings(text, int, text) to anon, authenticated;

notify pgrst, 'reload schema';

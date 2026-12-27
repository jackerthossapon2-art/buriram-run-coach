CREATE OR REPLACE FUNCTION public.run_ingest(jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare
  payload jsonb := coalesce($1, '{}'::jsonb);
  hdr jsonb := coalesce(nullif(current_setting('request.headers', true), '')::jsonb, '{}'::jsonb);
  k text := hdr->>'x-run-key';
  o uuid; arr jsonb; w jsonb; n integer := 0; seen integer := 0;
  nm text; st timestamptz; d date; dur numeric; km numeric; hr numeric; cad numeric; u text;
  ptype text; rtype text; pid text; secs integer; pace_s integer; t_txt text; p_txt text;
begin
  if k is null or length(k) < 32 then raise exception 'missing or invalid x-run-key' using errcode = '42501'; end if;
  select owner into o from public.run_ingest_keys where key_hash = encode(extensions.digest(k, 'sha256'), 'hex');
  if o is null then raise exception 'invalid x-run-key' using errcode = '42501'; end if;
  -- an export of a few days is a few KB; refuse anything far larger
  if octet_length(payload::text) > 1000000 then raise exception 'payload too large (max 1 MB)' using errcode = '54000'; end if;
  if payload ? 'test' then return jsonb_build_object('ok', true, 'test', true); end if;

  arr := case
    when payload ? 'data' then payload->'data'->'workouts'
    when payload ? 'workouts' then payload->'workouts'
    when jsonb_typeof(payload) = 'array' then payload
    else jsonb_build_array(payload) end;
  if arr is null or jsonb_typeof(arr) <> 'array' then arr := '[]'::jsonb; end if;

  for w in select value from jsonb_array_elements(arr) loop
    seen := seen + 1;
    if seen > 200 then exit; end if;   -- at most 200 workouts per call
    nm := coalesce(w->>'name', w->>'workoutActivityType', w->>'type', '');
    if not (w ? 'km') and nm !~* '(run|วิ่ง)' then continue; end if;
    st := public.run_ts(coalesce(w->>'start', w->>'startDate', w->>'start_date'));
    d := coalesce(
      case when (w->>'date') ~ '^\d{4}-\d{2}-\d{2}$' then (w->>'date')::date end,
      (st at time zone 'Asia/Bangkok')::date);
    if d is null then continue; end if;
    dur := coalesce(public.run_num(w->>'duration_s'), public.run_num(w->>'duration'));
    if dur is null and st is not null then
      dur := extract(epoch from (public.run_ts(coalesce(w->>'end', w->>'endDate')) - st));
    end if;
    km := public.run_num(w->>'km');
    if km is null then
      km := public.run_num(w->'distance'->>'qty'); u := lower(coalesce(w->'distance'->>'units', 'km'));
      if km is not null and u in ('mi', 'mile', 'miles') then km := km * 1.609344;
      elsif km is not null and u in ('m', 'meter', 'meters') then km := km / 1000; end if;
    end if;
    if km is null or km < 0.5 or km > 120 then continue; end if;
    hr := coalesce(public.run_num(w->>'hr'), public.run_num(w->'avgHeartRate'->>'qty'),
                   public.run_num(w->'heartRate'->'avg'->>'qty'), public.run_num(w->>'avg_hr'));
    cad := coalesce(public.run_num(w->>'cad'), public.run_num(w->'stepCadence'->>'qty'));
    secs := round(dur)::integer;
    pace_s := case when secs > 0 then round(secs / km)::integer end;
    -- hours keep every digit (10:30:00, not 0:30:00)
    t_txt := case when secs > 0 then (secs / 3600)::text || ':' || lpad(((secs % 3600) / 60)::text, 2, '0') || ':' || lpad((secs % 60)::text, 2, '0') end;
    p_txt := case when pace_s > 0 then (pace_s / 60)::text || '''' || lpad((pace_s % 60)::text, 2, '0') || '"' end;

    select data->>'type' into ptype from public.run_docs where owner = o and path = 'plan/' || d::text;
    rtype := case when ptype in ('easy','interval','long','mp','race','recovery') then ptype
                  when km >= 18 then 'long' else 'easy' end;
    pid := 'runs/' || d::text || '-w' || coalesce(extract(epoch from st)::bigint::text, substr(md5(w::text), 1, 10));

    -- a new run gets everything; a re-import only refreshes the watch numbers and keeps what the runner edited
    insert into public.run_docs (owner, path, data) values (o, pid, jsonb_strip_nulls(jsonb_build_object(
      'date', d::text, 'type', rtype, 'km', round(km, 2), 'source', 'watch',
      'time', t_txt, 'pace', p_txt,
      'hr', case when hr is not null then round(hr)::text end,
      'cad', case when cad is not null then round(cad)::text end,
      'note', 'นำเข้าจาก Apple Watch', 'created', (extract(epoch from now()) * 1000)::bigint)))
    on conflict (owner, path) do update set data = public.run_docs.data || jsonb_strip_nulls(jsonb_build_object(
      'km', excluded.data->'km', 'time', excluded.data->'time', 'pace', excluded.data->'pace',
      'hr', excluded.data->'hr', 'cad', excluded.data->'cad', 'source', 'watch'));

    update public.run_docs set data = data || '{"done": true}'::jsonb
      where owner = o and path = 'plan/' || d::text and coalesce(data->>'type', '') <> 'rest';
    n := n + 1;
  end loop;

  update public.run_ingest_keys set last_import = case when n > 0 then now() else last_import end,
         import_count = import_count + n where owner = o;
  return jsonb_build_object('ok', true, 'imported', n);
end $function$;

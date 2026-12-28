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
  o uuid; arr jsonb; w jsonb; n integer := 0; seen integer := 0; sk jsonb := '{}'::jsonb; why text;
  nm text; st timestamptz; d date; dur numeric; km numeric; hr numeric; cad numeric; u text;
  ptype text; pkm numeric; rtype text; pid text; ex text; secs integer; pace_s integer; t_txt text; p_txt text;
  okplan boolean;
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
    why := null;
    nm := coalesce(w->>'name', w->>'workoutActivityType', w->>'type', '');
    if not (w ? 'km') and nm !~* '(run|วิ่ง)' then why := 'not_run'; end if;

    if why is null then
      st := public.run_ts(coalesce(w->>'start', w->>'startDate', w->>'start_date'));
      d := case when (w->>'date') ~ '^\d{4}-\d{2}-\d{2}$' then (w->>'date')::date end;
      -- a Thai-calendar year (2569) or any date far from the start time: trust the start time
      if d is not null and st is not null and abs(extract(year from d) - extract(year from (st at time zone 'Asia/Bangkok'))) > 1 then d := null; end if;
      if d is not null and st is null and extract(year from d) >= 2400 then d := (d - interval '543 years')::date; end if;
      d := coalesce(d, (st at time zone 'Asia/Bangkok')::date);
      if d is null then why := 'no_date'; end if;
    end if;

    if why is null then
      -- numbers may arrive as text with a comma or a unit ("5,02", "5.02 km"); a duration never has decimals worth a comma ("3,000" s)
      dur := coalesce(public.run_num(regexp_replace(replace(w->>'duration_s', ',', ''), '[^0-9.]', '', 'g')),
                      public.run_num(regexp_replace(replace(w->>'duration', ',', ''), '[^0-9.]', '', 'g')));
      if dur is null and st is not null then
        dur := extract(epoch from (public.run_ts(coalesce(w->>'end', w->>'endDate')) - st));
      end if;
      km := public.run_num(regexp_replace(replace(w->>'km', ',', '.'), '[^0-9.]', '', 'g'));
      if km is null then
        km := public.run_num(replace(w->'distance'->>'qty', ',', '.')); u := lower(coalesce(w->'distance'->>'units', 'km'));
        if km is not null and u in ('mi', 'mile', 'miles') then km := km * 1.609344;
        elsif km is not null and u in ('m', 'meter', 'meters') then km := km / 1000; end if;
      end if;
      if km is null or km < 0.5 or km > 120 then why := 'bad_km'; end if;
    end if;

    if why is not null then
      sk := jsonb_set(sk, array[why], to_jsonb(coalesce((sk->>why)::int, 0) + 1));
      continue;
    end if;

    hr := coalesce(public.run_num(replace(w->>'hr', ',', '.')), public.run_num(w->'avgHeartRate'->>'qty'),
                   public.run_num(w->'heartRate'->'avg'->>'qty'), public.run_num(w->>'avg_hr'));
    if hr is not null and (hr < 30 or hr > 230) then hr := null; end if;     -- no samples arrive as 0
    cad := coalesce(public.run_num(replace(w->>'cad', ',', '.')), public.run_num(w->'stepCadence'->>'qty'));
    if cad is not null and (cad < 60 or cad > 260) then cad := null; end if;
    secs := round(dur)::integer;
    pace_s := case when secs > 0 then round(secs / km)::integer end;
    -- hours keep every digit (10:30:00, not 0:30:00)
    t_txt := case when secs > 0 then (secs / 3600)::text || ':' || lpad(((secs % 3600) / 60)::text, 2, '0') || ':' || lpad((secs % 60)::text, 2, '0') end;
    p_txt := case when pace_s > 0 then (pace_s / 60)::text || '''' || lpad((pace_s % 60)::text, 2, '0') || '"' end;

    -- the plan day counts as done only when this run covers at least half of the planned distance
    select data->>'type', public.run_num(substring(replace(data->>'km', ',', '.') from '\d+(?:\.\d+)?'))
      into ptype, pkm from public.run_docs where owner = o and path = 'plan/' || d::text;
    okplan := ptype is not null and ptype <> 'rest' and (pkm is null or pkm <= 0 or km >= 0.5 * pkm);
    rtype := case when okplan and ptype in ('easy','interval','long','mp','race','recovery') then ptype
                  when km >= 18 then 'long' else 'easy' end;

    -- the same run sent again (start shifts when "now − minutes" is re-run) updates the run already there
    ex := null;
    if st is not null then
      select path into ex from public.run_docs
        where owner = o and path like 'runs/' || d::text || '-w%' and coalesce(data->>'source', '') = 'watch'
          and substring(path from '-w(\d+)$') is not null
          and abs(substring(path from '-w(\d+)$')::bigint - extract(epoch from st)::bigint) <= 600
        order by abs(substring(path from '-w(\d+)$')::bigint - extract(epoch from st)::bigint) limit 1;
    end if;
    pid := coalesce(ex, 'runs/' || d::text || '-w' || coalesce(extract(epoch from st)::bigint::text, substr(md5(w::text), 1, 10)));
    if ex is not null then sk := jsonb_set(sk, '{dup_merged}', to_jsonb(coalesce((sk->>'dup_merged')::int, 0) + 1)); end if;

    -- a new run gets everything; a re-import only refreshes the watch numbers and keeps what the runner edited
    insert into public.run_docs (owner, path, data) values (o, pid, jsonb_strip_nulls(jsonb_build_object(
      'date', d::text, 'type', rtype, 'km', round(km, 2), 'source', 'watch',
      'time', t_txt, 'pace', p_txt, 'start', st,
      'hr', case when hr is not null then round(hr)::text end,
      'cad', case when cad is not null then round(cad)::text end,
      'note', 'นำเข้าจาก Apple Watch', 'created', (extract(epoch from now()) * 1000)::bigint)))
    on conflict (owner, path) do update set data = public.run_docs.data || jsonb_strip_nulls(jsonb_build_object(
      'km', excluded.data->'km', 'time', excluded.data->'time', 'pace', excluded.data->'pace',
      'hr', excluded.data->'hr', 'cad', excluded.data->'cad', 'source', 'watch'));

    if okplan then
      update public.run_docs set data = data || '{"done": true}'::jsonb
        where owner = o and path = 'plan/' || d::text;
    end if;
    n := n + 1;
  end loop;

  update public.run_ingest_keys set last_import = case when n > 0 then now() else last_import end,
         import_count = import_count + n where owner = o;
  return jsonb_build_object('ok', true, 'imported', n,
    'skipped', (select coalesce(sum(value::int), 0) from jsonb_each_text(sk) where key <> 'dup_merged'),
    'reasons', sk);
end $function$;

# 결함 수정 보고서 (Remediation) — 1.4.1

[FUNCTIONAL_AUDIT.md](FUNCTIONAL_AUDIT.md)의 실제 실행 중에 발견한 결함입니다.
모든 결함은 같은 순서로 처리했습니다: **재현 → 원인 분석 → 범위 확인 → 기존 구조 안에서 수정 → 회귀 테스트 추가(수정 전 실패 확인) → 실제 인스턴스에서 재검증**.
새 기능·새 의존성·구조 변경은 없습니다.

| ID | 심각도 | 메뉴/기능 | 한 줄 요약 | 상태 |
|---|---|---|---|---|
| AUD-01 | **High** | 범위 / 모든 진단 | URL 범위 하나가 그 호스트의 모든 포트와 Nmap 전체 스캔을 허용 | FIXED |
| AUD-02 | Medium | 작업 엔진 | 서버를 멈춰도 실행 중인 도구가 계속 스캔(고아 프로세스) | FIXED |
| AUD-03 | Medium | 설정 / 작업 | 동시 실행 수를 저장해도 재시작 전까지 적용되지 않음 | FIXED |
| AUD-04 | Medium | 결과 가져오기 | 구조가 다른 JSON 업로드 → HTTP 500 + 작업이 영원히 '실행 중' | FIXED |
| AUD-05 | Medium | Nikto / Lynis 파서 | 같은 ID의 서로 다른 원본 항목이 하나로 합쳐져 사라지고 제목·근거가 불일치 | FIXED |
| AUD-06 | Medium | 프로젝트 삭제 | "결과가 함께 삭제" 안내와 달리 작업 기록·원본 출력·PCAP 증거가 남음 | FIXED |
| AUD-07 | Medium | 네트워크 발견 / 자산 | 재스캔에서 닫힌 포트가 계속 '열림'으로 표시 | FIXED |
| AUD-08 | Low | 계정 | 비밀번호를 바꿔도 다른 세션이 유지됨 | FIXED |
| AUD-09 | Low | 계정 | 최초 비밀번호 변경 전에도 상태 변경 요청 가능 | FIXED |
| AUD-10 | Low | 실행 | 같은 데이터 디렉터리에 두 번째 서버를 띄우면 첫 서버의 실행 중 작업이 '중단됨'으로 바뀜 | FIXED |
| AUD-11 | Low | 웹 점검 | curl 7.81에서 상태 코드·IP·인증서 결과가 비어 있음(PROJECT_STATUS의 알려진 버그) | FIXED (7.81 실물 미검증) |
| AUD-12 | Low | 트래픽 / 증거 | 트래픽 화면의 무결성 확인이 포렌식 화면으로 이동 | FIXED |
| AUD-13 | Low | 입력 검증 | 숫자가 아닌 설정 값·잘못된 상태 값 같은 조작된 요청에 FastAPI 기본 422 JSON이 나오거나 조용히 무시됨 | 미수정 (화면 입력으로는 발생하지 않음) |

---

### AUD-01 (High) URL 범위가 호스트 전체를 허용
- **재현**: 범위에 `http://127.0.0.1:8099`만 등록 → `/api/scope/check`로 `127.0.0.1`(호스트), `http://127.0.0.1:22/`, `https://127.0.0.1:8443/` 확인 → 모두 허용.
  `/api/nmap/preview` → `nmap -sT -T3 -p- -sV … 127.0.0.1`(전체 포트) 생성.
- **기대**: REQUIREMENTS 14.2 "범위는 … URL(scheme·host·port)로 등록" → 등록한 출처만 허용. 포트 스캔은 IP/CIDR/호스트 항목이 있어야 함.
- **원인**: `scope._load()`가 URL 항목의 고정 IP를 일반 허용 대역(`allow_nets`)에 합쳤음. 계산한 `origins`는 쓰이지 않았음.
- **수정** `ksc/scope.py`: URL 항목은 `(scheme, host, port) → 고정 IP` 사전으로 분리. URL 대상은 IP/CIDR/호스트 항목, 또는 **같은 scheme·host·port의 URL 항목**으로만 허용.
  호스트·CIDR 대상(Nmap·캡처)은 URL 항목만으로는 `out_of_scope`.
- **재검증 (실제 인스턴스)**: 같은 프로젝트에서 호스트 → `out_of_scope`, `:8099` → 허용(webcheck 실제 실행 success), `:22`·`https` → `out_of_scope`, Nmap 실행 → `out_of_scope`.
- **회귀 테스트**: `test_url_scope_entry_is_origin_only`, `test_url_scope_by_hostname_and_ip_entry_still_covers_all_ports`(IP 항목은 여전히 모든 포트 허용).
- **남은 한계**: 같은 IP를 다른 이름(`localhost` vs `127.0.0.1`)으로 쓰면 다른 출처로 판단(엄격한 쪽).

### AUD-02 (Medium) 서버 종료 후 고아 스캔
- **재현**: `-p- -sV -T2` Nmap 실행 중 서버에 SIGTERM → 서버는 종료됐지만 `/usr/lib/nmap/nmap … 127.0.0.1` 프로세스가 계속 실행. 재시작한 서버는 같은 작업을 `interrupted`로 표시.
  결과적으로 타임아웃·취소가 적용되지 않는 스캔이 남음.
- **원인**: 도구를 `start_new_session=True`(별도 프로세스 그룹)로 실행하므로 서버 종료 신호가 전달되지 않는데, 종료 시 정리 코드가 없었음.
- **수정**: `runner.shutdown()` 추가(실행 중인 모든 프로세스 그룹 종료 → `interrupted` 기록). `ksc/app.py`의 FastAPI `lifespan` 종료 단계에서 호출.
  `run.sh --stop/--restart`는 이 정리가 끝날 때까지(최대 10초) 기다리도록 변경.
- **재검증**: 실행 중(job 49)인 서버에 SIGTERM → nmap 프로세스 없음, job 49 `interrupted`.
- **리뷰 후 보강**: 코드 리뷰에서 `pre()`(실행 직전 범위 재확인) 중 종료되면 도구가 빠져나갈 수 있는 경합을 찾음. 등록과 종료 플래그를 같은 잠금으로 처리하고 병렬 종료로 바꿈.
  최종 코드로 SIGTERM 재검증(job 59: 0.7초 안에 종료, nmap 없음, `interrupted`). 회귀 테스트 `test_shutdown_during_pre_exec_check_still_kills_tool`.
- **회귀 테스트**: `test_shutdown_kills_running_jobs`(프로세스가 실제로 사라졌는지 `os.kill(pid, 0)`로 확인).
- **남은 한계**: SIGKILL·전원 차단은 정리할 수 없음(다음 시작 시 `interrupted` 표시는 유지).

### AUD-03 (Medium) 동시 실행 수 설정 미적용
- **재현**: 설정에서 동시 실행 1 저장("저장되었습니다") → Nmap 2개 실행 → 두 작업 모두 `running`.
- **원인**: 첫 작업 때 `BoundedSemaphore(max_concurrent)`를 한 번 만들고 이후 설정을 다시 읽지 않았음.
- **수정** `ksc/runner.py`: `threading.Condition` + 실행 중 개수로 바꾸고 기다릴 때마다 설정을 다시 읽음. 대기 중 취소·종료도 즉시 반영.
- **재검증**: 1로 저장 → `[running, queued]`, 대기 작업 취소 → `cancelled`, 2로 되돌림.
- **회귀 테스트**: `test_concurrency_limit_change_applies_without_restart`(엔진이 기본값으로 이미 시작된 뒤 설정 변경).

### AUD-04 (Medium) 가져오기 작업이 '실행 중'에 멈춤
- **재현**: Trivy 종류로 `[]`, `"x"`, Checkov 종류로 `42` 업로드 → HTTP 500, 작업 행이 `running`으로 남음(재시작 전까지 화면에서 계속 실행 중).
- **원인**: `imports.run()`이 `ValueError/KeyError/TypeError/ParseError`만 잡아서, `AttributeError`(예: `list.get`)가 그대로 올라감.
- **수정** `ksc/imports.py`: 모든 예외를 잡아 `failed` + `parse_error: <종류>: <내용>`으로 기록(runner와 같은 원칙: 작업 행은 반드시 최종 상태에 도달).
- **재검증**: 같은 세 파일 → HTTP 200, `failed`, `parse_error: AttributeError: …`.
- **회귀 테스트**: `test_import_wrong_shape_reaches_final_state` 6가지(trivy·checkov·suricata·pingcastle·openvas).

### AUD-05 (Medium) 원본 항목이 Finding에서 사라짐
- **재현 1 (Nikto)**: 원본 `nikto.json` 13건 → Finding 12건. ID `013587`(헤더 누락)이 permissions-policy·referrer-policy 두 건을 같은 URL `/`에 보고 →
  같은 dedup 키 → 하나로 합쳐지고 **제목은 permissions-policy, 근거는 referrer-policy**.
- **재현 2 (Lynis)**: 실제 로컬 감사 원본 54건(경고 2 + 제안 52) → Finding 48건. `AUTH-9286`(최소/최대 비밀번호 기간), `FILE-6310`(/home·/var), `NETW-3200`(dccp·sctp·rds·tipc)이 각각 하나로 합쳐짐.
- **원인**: 규칙 ID를 도구 ID(+URL/세부)로만 만들어서, 같은 ID 안의 서로 다른 메시지를 구분하지 못했음.
- **수정**: Nikto는 헤더 누락 메시지의 헤더 이름을, Lynis는 세부 값이 없을 때 제안 문장을 규칙 ID에 포함(`ksc/webtools.py`, `ksc/imports.py`).
- **재검증**: Nikto 재실행 원본 13 == Finding 13, Lynis 재실행 원본 54(고유) == Finding 54.
- **회귀 테스트**: `test_nikto_items_with_same_id_are_not_merged`(제목이 근거에 포함되는지까지), `test_lynis_suggestions_with_same_test_id_are_not_merged`.
- **남은 한계**: 1.4.0 이전에 합쳐진 키로 만들어진 Finding은 다음 재진단 때 '이번 실행에서 미검출'로 한 번 표시됨(새 키로 다시 생성). 필요하면 오탐/조치 완료로 정리하면 됨.

### AUD-06 (Medium) 프로젝트 삭제 후 결과 파일 잔존
- **재현**: webcheck 1회 + PCAP 업로드 후 이름 확인 삭제 → findings·assets는 삭제, **jobs 2행·evidence 1행·작업 디렉터리 2개·PCAP 파일이 남음**. `/jobs?all=1`에는 프로젝트 없는 작업으로 계속 보임.
- **원인**: `jobs`, `evidence`, `easy_progress` 테이블에 외래 키 연쇄 삭제가 없고, 삭제 처리도 프로젝트 행만 지웠음.
- **수정** `ksc/app.py` `project_delete`: 실행 중 작업 취소 → 작업·증거 디렉터리 삭제(**데이터 디렉터리 안의 경로만**, 데이터 디렉터리 자체는 제외) → jobs·evidence·easy_progress 행 삭제 → 프로젝트 삭제.
- **재검증**: 같은 절차 → 행 0건, 파일 0개, 데이터 디렉터리·DB 유지.
- **회귀 테스트**: `test_project_delete_removes_jobs_and_evidence_files`.

### AUD-07 (Medium) 닫힌 포트가 계속 '열림'
- **재현**: 실습 앱(8443) 실행 중 상위 100포트 스캔 → open. 앱 중지 후 다시 스캔 → 원본 XML에는 `<extraports state="closed" count="99">`(8443 포함)인데 DB는 계속 `open`. 대시보드·자산 화면이 원본과 다름.
- **원인**: 파서가 개별 `<port>` 항목만 반영했음. Nmap은 닫힌 포트가 많으면 개별 항목 대신 `extraports`로 요약함(20포트 스캔에서는 개별 항목이라 문제가 드러나지 않았음).
- **수정** `ksc/nmap.py`: `<scaninfo services>`에서 이번에 검사한 포트 집합을 계산 → 검사했지만 열림으로 보고되지 않은 기존 open 서비스는 `closed`.
- **재검증**: 실습 앱 실행 → open, 중지 → closed, 다시 실행 → open.
- **회귀 테스트**: `test_nmap_rescan_closes_ports_hidden_in_extraports`.

### AUD-08 (Low) 비밀번호 변경 후 다른 세션 유지
- **재현**: 같은 계정으로 세션 2개 → 세션 1에서 비밀번호 변경 → 세션 2가 계속 200.
- **수정** `ksc/auth.py` `change_password(..., keep=현재 토큰)`: 다른 세션 삭제. `tests/conftest.py`의 테스트 클라이언트도 자기 세션을 유지하도록 `keep` 전달.
- **재검증**: 새 인스턴스에서 세션 2 → 303 `/login`, 변경한 세션은 200.
- **회귀 테스트**: `test_password_change_ends_other_sessions`.

### AUD-09 (Low) 최초 비밀번호 변경 전 상태 변경 가능
- **재현**: 최초 비밀번호로 로그인 직후, 변경하지 않고 `POST /projects` → 프로젝트 생성됨.
- **수정** `ksc/app.py` 미들웨어: `must_change` 세션은 비밀번호 변경·로그아웃만 허용(폼은 변경 화면으로 303, API는 403 `must_change`).
- **재검증**: 새 인스턴스에서 폼 → 303 `/account/password`, API → 403, 프로젝트 생성 안 됨.
- **회귀 테스트**: `test_must_change_blocks_state_changes`.

### AUD-10 (Low) 같은 데이터 디렉터리에 두 서버
- **재현**: 서버 실행 중 같은 `KSC_DATA`로 `python -m ksc` → 다음 포트(8011)로 떠서 `recover()`가 첫 서버의 실행 중 작업을 `interrupted`로 변경. 첫 서버가 작업을 끝내면 상태가 다시 바뀜.
- **수정** `ksc/__main__.py`: 데이터 디렉터리의 `ksc.lock`에 `fcntl.flock` → 두 번째 서버는 안내 후 종료(exit 1).
- **재검증**: "KSC is already running on … Use ./run.sh --restart" exit 1, 기존 작업 상태 변화 없음.
- **회귀 테스트**: `test_second_instance_on_same_data_dir_is_refused`.

### AUD-11 (Low) curl 7.81 호환
- **원인**: `-w %{json}` 결과를 `{"certs"…}` 정규식으로 찾았는데, `certs` 키는 curl 7.88 이후에만 있음.
- **수정** `ksc/webtools.py` `_curl_json()`: 출력의 마지막 JSON 객체 줄(`http_code` 포함)을 파싱.
- **재검증**: 실제 curl 8.23 출력(job 3, 4)에서 상태 코드·IP·`ssl_verify_result`(0, 18)가 수정 전과 같음. 7.81 형식은 자동 테스트로 확인.
- **회귀 테스트**: `test_webcheck_parses_curl_json_without_certs_key`.
- **남은 한계**: 실제 curl 7.81 바이너리(Ubuntu 22.04)에서는 실행하지 못함 → NOT TESTED.

### AUD-12 (Low) 무결성 확인 후 다른 화면으로 이동
- **수정** `ksc/app.py`: Easy Center가 아닌 경우 요청을 보낸 화면(`Referer` 경로)으로 `?verified=` 결과와 함께 복귀.
- **재검증**: `/traffic`에서 확인 → `/traffic?verified=25`. **회귀 테스트**: `test_evidence_verify_returns_to_referring_area`.

### AUD-13 (Low, 미수정) 조작된 요청의 오류 형식
- 숫자가 아닌 설정 값 → FastAPI 기본 422 JSON, 목록에 없는 Finding 상태 값 → 변경 없이 상세 화면으로 이동, `/assets/abc` → 422.
- 화면에서는 숫자 입력·선택 목록으로만 값을 보내므로 일반 사용에서는 생기지 않음. 상태가 바뀌지 않고 오류가 성공으로 표시되지도 않으므로 이번 범위에서는 기록만 함.

## 리뷰 도구 사용
- `pr-review-toolkit:code-reviewer`: 수정 diff 전체를 독립적으로 리뷰. 실제 문제 1건(AUD-02 경합)을 찾아 수정했고, 자세한 내용은 REGRESSION_REPORT 4절에 있습니다.
- `ponytail`: 수정마다 기존 함수·구조 안에서 가장 작은 변경으로 제한(새 모듈·의존성 없음).
- 보안 관점 확인: 범위 검증(AUD-01), 세션(AUD-08/09), 삭제 경로 제한(AUD-06의 데이터 디렉터리 내부 확인)을 직접 재검증함.

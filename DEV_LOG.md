# DEV_LOG

## 2026-12-05 세션 1
- 환경 확인: Kali 2026.4, Python 3.14, Node 24, sudo 비밀번호 필요, nmap/nuclei/nikto/whatweb/sslscan/tshark/exiftool 설치됨, lynis/trivy/checkov 미설치.
- 스택: FastAPI+Jinja2+vanilla JS+SQLite. 이유: 빌드 단계 없음, 오프라인, 단일 VM, 유지보수 용이.
- 권한 분리: root 브로커를 만들지 않음. Kali nmap 바이너리의 기존 cap_net_raw를 감지해 사용.
- 디자인: UI/UX Pro Max 추천(App shell, 다크 네이비, dense) + 브랜드 색(#83b6ed, #57dfa4). 외부 폰트 없음(오프라인).
- 교육 콘텐츠를 M3 이전에 일부 선행: Nmap 결과의 포트가 바로 학습 카드로 연결되도록.

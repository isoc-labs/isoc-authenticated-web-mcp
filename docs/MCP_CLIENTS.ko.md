# 범용 MCP OAuth 연결 안내 — 개발 후보

별도 승인 및 운영 배포 완료 후 사용할 주소: `https://browser.isoc.ooo/mcp`.
현재 운영 서비스에 신규 기능이 이미 반영되었다는 의미는 아니다. 현재 개발 검증 주소는 `https://browser-dev.isoc.ooo/mcp` 이다. 운영 커넥터를 교체하지 않고 별도로 등록한다.

| 클라이언트 | 연결 방법 | 검증 상태 |
|---|---|---|
| ChatGPT | 사용자 정의 커넥터에 원격 MCP URL을 입력하고 브라우저에서 승인 | 이전 릴리스 확인, 후보 재검증 필요 |
| Claude | 사용자 정의 커넥터에 URL 입력 후 브라우저 승인 | 이전 릴리스 확인, 후보 재검증 필요 |
| Claude Code | `claude mcp add --transport http isoc-web <MCP_URL>` 후 `/mcp`에서 인증 | 2.1.332 실제 CLI OAuth 로그인 및 MCP Connected 확인(격리 환경 및 공개 개발 HTTPS) |
| Codex | `codex mcp add isoc-web --url <MCP_URL>` 후 필요시 `codex mcp login isoc-web` | 0.172.0 공개 개발 HTTPS에서 실제 CLI CIMD·DCR OAuth 로그인 및 테스트용 파일 저장소 기반 로컬 로그아웃 통과, 도구 호출 미검증 |
| Cursor | MCP 설정에 원격 MCP URL 추가 | 웹/로컬 혼합 Callback 등록 정책 테스트 통과, 실제 클라이언트 미검증 |
| VS Code | MCP 설정에 `type: http`, `url: <MCP_URL>` 서버 추가 | 공개 CIMD 메타데이터 및 등록 Callback 확인, 실제 IDE 검증 필요 |
| Gemini CLI | MCP 서버 설정에 `httpUrl: <MCP_URL>` 지정, 필요시 `/mcp auth isoc-web` | 0.71.1 실제 MCP 설정 등록 완료, 비신뢰 작업 디렉터리 정책으로 연결 비활성화. 승인된 작업 공간에서 OAuth 검증 필요 |
| MCP Inspector | Streamable HTTP와 MCP URL을 설정하고 OAuth 진행 | 2.17.0 실제 mcpdo CLI OAuth·tools/list·auth_status 통과(격리 환경 및 공개 개발 HTTPS) |

DCR, 사전 등록 public client, public-client CIMD 및 PKCE S256을 지원하는 개발 후보다. 모든 인증 방식, 임의 HTTP 주소, 와일드카드 도메인 또는 모든 CIMD URL 문법을 지원하는 것은 아니다. 세부 제한은 [OAuth 통합 문서](OAUTH_INTEGRATION.md)를 참조한다.

OAuth 승인 후 `auth_status`를 호출하고, 사이트 로그인이 필요하면 `authenticate`에서 발급된 비공개 로그인 링크를 연다. 비밀번호와 OTP는 해당 사이트 인증 화면에서만 입력하며 채팅에 제공하지 않는다. 검색, 원본 가져오기, 토큰 갱신, 연결별 데이터 격리, 로그아웃 및 연결 폐기를 검증한다.

등록 오류가 나면 전체 Redirect URI 목록, application type, token endpoint 인증 방식 및 resource를 확인한다. 로컬 Loopback은 포트 생략 또는 유효한 0이 아닌 포트 등록이 가능하며 인증 요청 시 포트만 변경할 수 있다. 토큰 교환은 실제 인증 URI와 정확히 일치해야 한다. 미등록 HTTPS Callback은 검토 후 운영자 승인하에 정확한 URL 정책 또는 사전 등록으로 처리한다. PKCE 및 Redirect URI 검증을 해제하지 않는다.

격리된 Chromium 시험은 Playwright Chromium이 설치된 개발 환경에서 `cargo build -p isoc-server --locked` 후
`python scripts/test-native-browser-oauth.py --binary target/debug/isoc-server`로 실행한다. localhost, IPv4, IPv6, 사전 등록 IPv4의 브라우저 Callback, PKCE, MCP 도구 조회 및 연결 폐기 테스트를 통과했다. 별도 실제 클라이언트 검증은 소스 fcb7e68에서 수행했다. Claude Code 로그인 및 Connected, Codex CIMD·DCR 로그인, Inspector 로그인·tools/list·auth_status를 확인했다. VS Code, Claude Code, Codex 공개 메타데이터 전송도 통과했다. 호스팅 클라이언트 또는 실제 웹사이트 로그인 E2E 완료를 의미하지 않는다.

클라이언트별 공식 문서 링크는 [영문 가이드](MCP_CLIENTS.md)를 참조한다.

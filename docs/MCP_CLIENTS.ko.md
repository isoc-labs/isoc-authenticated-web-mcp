# MCP OAuth 연결 안내

운영 MCP 주소: `https://browser.isoc.ooo/mcp`. 2026년 11월 30일 OAuth 호환성 개선이 운영에 반영되었습니다. 별도의 ISOC 계정, 클라이언트 시크릿 또는 API 키는 필요하지 않습니다. 기존 AI 계정과 본인의 Stellar Cyber 기술 문서 접근 권한을 사용하세요.

| 지원 클라이언트 | 연결 방법 | 검증 환경 |
|---|---|---|
| ChatGPT | 사용자 지정 원격 MCP 서버 추가 후 브라우저에서 승인 | 웹 |
| Claude | URL로 사용자 지정 커넥터 추가 후 브라우저에서 승인 | 웹 |
| Claude Code | `claude mcp add --transport http isoc-web https://browser.isoc.ooo/mcp` 실행 후 `/mcp`에서 인증 | 2.1.332 |
| Codex | `codex mcp add isoc-web --url https://browser.isoc.ooo/mcp` 실행 후 필요 시 `codex mcp login isoc-web` | 0.172.0 |

## 처음 사용하기

일반 브라우저에서 OAuth 연결을 승인한 뒤 AI에 ISOC Web MCP로 Stellar Cyber 기술 문서를 검색하도록 요청하세요. 로그인이 필요하면 authenticate에서 받은 링크를 열고 이메일과 인증 코드를 브라우저에서만 입력하세요. 같은 AI 연결로 돌아와 질문을 다시 요청합니다. 연결마다 사이트 세션이 분리되며 유효한 세션은 새 채팅에서도 재사용됩니다. ChatGPT와 Claude는 지원되는 모바일 앱에서도 같은 계정의 등록된 커넥터를 사용할 수 있습니다.

이미 등록했다면 우선 인증을 재시도하고 정상 연결을 삭제하지 마세요. 네이티브 Loopback 포트 가변 등록과 실제 승인 Callback의 정확한 토큰 교환 검증을 지원합니다. 문제가 지속되면 클라이언트 버전과 오류 메시지를 공유하되 인증 정보나 토큰은 공유하지 마세요. 지원 인증 방식과 제한은 [OAuth 통합 문서](OAUTH_INTEGRATION.md)를 참고하세요.

## 검증 및 지원 범위

네 개 클라이언트는 현재 운영과 동일한 바이너리(소스 70dfaff)에서 실제 인증, 검색·원문 조회, 원본 PNG/PDF 수신, 로그아웃·재인증의 범위별 검증을 통과했습니다. 파일 활용은 클라이언트와 실행 환경에 따라 달라질 수 있습니다. 운영 배포 후 기존 ChatGPT 연결의 인증 유지 및 검색·조회와 ChatGPT, Claude Code, Codex의 공개 CIMD/Callback/승인 페이지 사전 점검을 확인했습니다. 이 사전 점검에서 신규 운영 사용자 인증을 완료한 것은 아닙니다. Cursor, VS Code, Gemini는 검증된 지원 목록에 포함하지 않으며 MCP Inspector는 보조 진단용입니다. 전체 제품의 정식 사용자 검증은 별도입니다. 개발 전용 주소는 `https://browser-dev.isoc.ooo/mcp`이며 운영 연결을 교체하지 마세요.

클라이언트별 공식 문서 링크는 [영문 가이드](MCP_CLIENTS.md)를 참조한다.

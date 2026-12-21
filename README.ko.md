# envdrift-mcp

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-voni1004-png-envdrift-mcp-2d02eab7/badge.svg)](https://www.tensorblock.co/mcp/servers/github-voni1004-png-envdrift-mcp-2d02eab7)

**AI 에이전트를 위한 무유출(Zero-Leak) 환경변수 게이트입니다.** `.env` / `.env.example` / 코드 간 드리프트와 환경변수 계약을 **시크릿 값을 절대 반환하지 않고** 검사합니다.

AI 코딩 에이전트가 무엇이 설정돼 있는지 보려고 `.env`를 열면 그 안의 모든 시크릿이 모델 컨텍스트로 들어갑니다. `envdrift-mcp`는 파일을 로컬에서만 읽고 키 이름, 값 분류(`url`, `port`, `placeholder` 등), 마스킹된 길이, 구조화된 PASS/WARN/FAIL 결과만 돌려줍니다.

## MCP 툴 5종

| 툴 | 기능 |
| :--- | :--- |
| `env_inspect` | 값 없이 구조·키 메타데이터, 중복·빈 값·BOM·줄바꿈 문제, 예시 파일/공개 접두사 키의 시크릿 위생 경고 |
| `env_scan_drift` | Python/JS/TS 코드 참조와 `.env` / `.env.example` 비교: 누락·미기재·미사용 키, 동적 참조 |
| `env_validate_contract` | JSON 계약(필수, 타입, enum, 안전 정규식, min/max) 기준 키별 통과/실패만 반환 |
| `env_compare_envs` | 두 env 파일의 키 집합·값 분류·플레이스홀더 잔존 비교(값 일치 여부는 노출하지 않음) |
| `env_sync_example` | 주석·빈 줄·키 순서·줄바꿈을 보존하며 `.env.example` 생성/갱신, 실제 값은 플레이스홀더로 대체. 기본 dry-run |

## 설치 및 실행

```bash
# GitHub에서 바로 실행 (PyPI 등록 전에도 동작)
uvx --from git+https://github.com/voni1004-png/envdrift-mcp.git envdrift-mcp
uvx --from git+https://github.com/voni1004-png/envdrift-mcp.git envdrift scan . --json
```

MCP 설정:

```json
{
  "mcpServers": {
    "envdrift": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/voni1004-png/envdrift-mcp.git", "envdrift-mcp"],
      "env": { "ENVDRIFT_ALLOWED_DIRS": "/absolute/path/to/project" }
    }
  }
}
```

## 보안 기본값

- `ENVDRIFT_ALLOWED_DIRS`(기본: 현재 작업 폴더) 밖 접근 차단, `..`·심볼릭 링크/Junction·UNC·URL·Windows 예약어·제어문자 차단
- 용량 상한: env/계약 파일 1 MiB·10,000줄, 소스 파일 2 MiB, 스캔 파일 5,000개
- 원자적 쓰기, 기존 출력 파일은 `allow_overwrite=true` 없이는 덮어쓰지 않음
- 변수 보간은 절대 실행하지 않음

## 라이선스

MIT

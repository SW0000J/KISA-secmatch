# 수집 결과 형식 (버전 1)

수집 스크립트가 만들고 `kisa-secmatch`가 읽는 파일의 약속이다.

- UTF-8(BOM 없음), 줄바꿈은 LF, 열은 탭으로 구분한다.
- 빈 값은 빈 열로 둔다. 값 안의 탭과 줄바꿈은 공백으로 바꾼다.
- 읽은 값을 그대로 적는다. 해석은 `kisa-secmatch`가 한다.

| 행 | 열 |
|---|---|
| `#format` | 형식 버전 |
| `#collector` | 수집기 버전 |
| `#host` | 컴퓨터 이름, 수집 시각(UTC) |
| `os` (Windows) | `windows`, 표시 버전(26H2), 빌드.UBR, 설치 종류(Client, Server), 아키텍처, 제품 이름 |
| `os` (Linux) | `linux`, 배포판(`ubuntu`, `rocky`), 배포판 버전, 실행 중인 커널, 아키텍처, 배포판 이름 |
| `app` | `win`, 이름, 버전, 게시자, 범위(`machine64`, `machine32`, `user`), 실행 파일 버전 |
| `comp` | 설치 목록에 버전이 나오지 않는 Windows 구성 요소. 아래 표 |
| `pkg` | 아래 표 |
| `kb` | 설치된 업데이트 번호 |
| `source` | 읽은 곳, 성공 건수, 실패 건수 |
| `#end` | `#`으로 시작하지 않는 행의 수. 다르면 중간에 잘린 파일이다 |

### `comp` 행

| 종류 | 버전 | 셋째 값 | 넷째 값 |
|---|---|---|---|
| `office` | Office 버전(`16.0.20625.20232`) | 업데이트 채널 번호 | 제품 이름(`O365BusinessRetail`) |
| `net4` | .NET Framework 4.x의 파일 가운데 가장 높은 버전 | 릴리스 번호(`533320`) | 빈 값 |
| `net35` | .NET Framework 3.5의 파일 가운데 가장 높은 버전 | 빈 값 | 빈 값 |

설치되지 않은 것은 적지 않는다. 읽지 못하면 `source`의 `component` 행에 실패 건수로 더한다.

### `pkg` 행

Linux 패키지 하나를 나타낸다. 설정 파일만 남은 패키지는 넣지 않는다.

| 열 | deb | rpm |
|---|---|---|
| 종류 | `deb` | `rpm` |
| 이름, 버전, 아키텍처 | 그대로 | 버전은 `epoch:version-release` |
| 원본 패키지 | 이름(`libssl3t64` → `openssl`) | 원본 파일 이름(`openssl-3.2.2-6.el9_5.src.rpm`) |
| 원본 버전 | 원본 패키지의 버전 | 빈 값 |
| 모듈 | 빈 값 | 모듈 이름(`nodejs:20:...`) |
| 만든 곳 | Maintainer | Vendor. 같은 배포판도 버전마다 다르다(Rocky 8은 `Rocky`, 9부터는 `Rocky Enterprise Software Foundation`). `glibc` 같은 기본 패키지를 만든 곳을 그 배포판의 공식 제공자로 본다 |
| 저장소 | 설치된 버전을 제공하는 저장소. `Origin/Suite/Codename` 형식이며 여러 개면 <code>&#124;</code>로 구분한다. Origin이 없으면 `unlabeled`. 예: `Ubuntu/noble-backports/noble` | 빈 값 |
| 상태 | dpkg 상태. `ii` 정상, `hi` 업데이트 고정 | 빈 값 |

`dpkg`와 `rpm`에 기록된 것만 수집한다. 압축을 풀어 설치한 프로그램, snap, pip와 npm 패키지, 컨테이너 이미지 안의 프로그램은 들어 있지 않다.

`source` 행의 성공 건수는 `pkg` 행의 수와 같아야 한다. 이름이나 버전을 읽지 못한 패키지는 넣지 않고 실패 건수에 더한다.

저장소가 비어 있으면 배포판 패키지라고 볼 수 없다. 더 새로운 버전이 나와 저장소에서 빠진 버전이거나, 파일로 직접 설치한 패키지다.

종료 코드: 0 성공, 2 실행 환경 오류(32비트 PowerShell, 지원하지 않는 배포판 등), 3 수집 실패. 실패하면 기존 결과 파일을 바꾸지 않는다.

# 변경 기록

이 프로젝트에서 눈에 띄게 바뀐 것을 버전마다 적습니다. 형식은 [Keep a Changelog](https://keepachangelog.com/ko/1.1.0/)를, 버전 번호는 [SemVer](https://semver.org/lang/ko/)를 따릅니다.

1.0.0 전에는 번호를 이렇게 씁니다.

| 올리는 자리 | 뜻 | 운영자가 할 일 |
|---|---|---|
| 가운데 (0.**2**.0) | VM의 스크립트를 다시 복사해야 하거나, 수집 결과 형식이나 설정이 바뀜 | 버전의 "업데이트할 때"를 따름 |
| 끝 (0.1.**1**) | 관제 노드만 올리면 됨 | [guide/update.md](guide/update.md)의 관제 노드 순서 |

업데이트하는 순서는 [guide/update.md](guide/update.md)에 있습니다.

## [0.1.0] - 2026-12-23

첫 버전입니다.

### 추가

- **수집:** Windows PC와 서버(PowerShell), Linux 서버(POSIX sh)의 설치 목록을 관리자 권한 없이 파일로 만듭니다.
- **판정:** KISA 보안공지와 KNVD에 나온 취약점을 설치 버전과 비교합니다.
  - Windows와 Office, Edge, .NET Framework 등은 Microsoft 보안 업데이트 자료와 비교합니다.
  - 일반 프로그램은 CVE 원본의 영향 범위와 KISA 공지의 버전표로 비교합니다.
  - Linux 패키지는 Grype로 배포판의 보안 자료와 비교합니다. Ubuntu, Debian, Rocky는 공식 자료와 대조했습니다.
  - 지원이 끝난 Windows와 Linux 배포판을 알립니다.
- **여러 대 점검:** 수집 결과 여러 개를 한 번에 점검해 한 화면에 모읍니다.
- **알림:** 정기 점검에서 지난 알림 뒤 새로 생긴 취약점을 메일로 알립니다.
- **업로드:** VM과 PC가 매일 수집 결과를 관제 노드에 SFTP로 올립니다. 관제 노드는 VM에 접속하지 않습니다.
- **관제 노드:** Windows와 Linux 어느 쪽에서도 운영합니다.
- **버전 표시:** `kisa-secmatch --version`, 보내는 스크립트의 `--status`(Windows `-Status`)가 버전을 보여 줍니다. `upload list`와 결과 화면이 VM마다 수집 스크립트의 버전을 보여 줍니다. 실행 기록(`data/logs`)의 머리줄에 관제 노드의 버전을 적습니다.
- **문서:** 적용 점검표([guide/deploy.md](guide/deploy.md)), 구조 문서([ARCHITECTURE.md](ARCHITECTURE.md)), 업데이트 안내([guide/update.md](guide/update.md)).

### 확인한 환경

[README의 지원 OS](README.md#지원-os)에 있습니다. Linux 배포판 12종의 컨테이너, GitHub의 Windows Server 2022·2025, SELinux가 켜진 Rocky 9와 CentOS 7 가상 머신에서 확인했습니다.

### 업데이트할 때

- 첫 버전이라 옮겨 올 것이 없습니다.
- 수집 결과 형식 버전: 1
- 이 관제 노드가 받는 가장 낮은 수집 스크립트 버전: 0.1.0

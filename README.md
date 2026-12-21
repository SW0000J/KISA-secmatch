# KISA-secmatch

KISA 보안공지에 나온 취약점이 내 컴퓨터에 설치된 소프트웨어에 있는지 확인하고, 업데이트할 버전을 알려 주는 도구입니다.

> **KISA(한국인터넷진흥원)와 관련 없는 비공식 도구입니다.** 결과는 참고용이며, 조치 전에 제조사 공지를 확인하세요.

## 지금 되는 것

- Windows PC의 설치 목록과 Windows 빌드 번호를 읽습니다. 관리자 권한이 필요 없습니다.
- KISA 보안공지와 KNVD에 나온 취약점을 CVE 원본과 대조해 판정합니다. Windows 자체는 Microsoft 보안 업데이트 자료와 비교합니다.
- Ubuntu, Debian, Rocky 서버에서 수집한 패키지 목록도 같은 방식으로 점검합니다.
- 여러 대의 수집 결과를 한 번에 점검해 한 화면에 모읍니다.
- 결과를 HTML 파일로 만듭니다.

> **최근 90일의 KISA 공지와 KNVD에 없는 취약점은 점검하지 않습니다.** 결과가 없어도 안전하다는 뜻이 아닙니다. 자동 보안 업데이트를 함께 켜 두세요.

## 실행

[uv](https://docs.astral.sh/uv/)가 필요합니다.

```shell
git clone https://github.com/SW0000J/KISA-secmatch.git
cd KISA-secmatch
uv run kisa-secmatch
```

처음에는 공지를 1초에 한 건씩 받으므로 몇 분 걸립니다. 다음부터는 받은 자료를 다시 씁니다. 결과는 `data/report.html`에 저장됩니다.

| 옵션 | 뜻 |
|---|---|
| `--days 180` | 비교할 KISA 공지 기간. 기본값은 90일이며, 지난 공지의 취약점은 고치지 않았어도 결과에 나오지 않음 |
| `--inventory 경로` | 이 PC 대신 수집 결과 파일을 점검. Linux 서버의 결과도 가능. 파일을 여러 개 주거나 폴더를 주면 모두 점검해 한 화면에 모음 |
| `--install-grype` | Linux 판정에 쓰는 Grype를 받아 확인하고 설치 |
| `--data 폴더` | 결과와 받은 자료를 둘 폴더 |
| `--no-open` | 결과 화면을 열지 않음 |

### Linux 서버 점검

서버에서 패키지 목록을 파일로 저장합니다. root 권한과 추가 설치가 필요 없습니다.

```shell
sh kisa-sec-collect.sh server.tsv
```

스크립트는 [collector/linux](collector/linux/kisa-sec-collect.sh)에 있습니다. 만든 파일을 PC로 옮겨 점검합니다.

```shell
uv run kisa-secmatch --inventory server.tsv --install-grype
```

Linux 판정에는 외부 프로그램 [Grype](https://github.com/anchore/grype) 0.122.1을 씁니다. `--install-grype`는 처음 한 번만 필요합니다. 공식 배포 파일(32MB)을 받아 공개된 SHA-256과 비교하고, 다르면 설치하지 않습니다.

점검할 때마다 취약점 자료를 220MB쯤 받습니다. 압축을 풀면 약 3.6GB이며 점검이 끝나면 지웁니다. 여러 대를 한 번에 점검하면 한 번만 받습니다.

| 배포판 | 점검 |
|---|---|
| Ubuntu, Debian, Rocky | 배포판의 공식 보안 자료와 항목별로 대조해 확인함 (Ubuntu 커널은 제외) |
| RHEL, AlmaLinux | Rocky와 같은 Red Hat 자료로 비교. 이 배포판의 공식 자료와 대조하지는 않음. AlmaLinux의 모듈은 빌드 번호가 달라 "확인 필요"로 표시 |
| Oracle Linux, Amazon Linux, Fedora, CentOS | 버전을 비교하지 않음. 관련된 취약점을 찾으면 이미 고친 것도 "확인 필요"로 표시하며, 찾지 못하는 것도 있음 |
| openSUSE, Alpine 등 | 지원하지 않음. 수집할 때 알리고 멈춤 |

지원이 끝난 버전(Rocky 8의 PHP 8.0 모듈, Rocky 9의 Java 11 등)은 취약해도 배포판 자료에 나오지 않으므로 "확인 필요"로 표시합니다.

KISA 공지에 나온 취약점의 기록이 배포판 자료에 아예 없으면 같은 이름의 패키지를 "확인 필요"로 표시합니다.

배포판이 아닌 곳(nginx.org, PPA, EPEL 등)에서 받은 패키지는 버전을 비교하지 못합니다. KISA 공지에 나온 제품이면 "확인 필요"로 알려 주므로 공지의 버전과 직접 비교하세요.

### 여러 대 점검

서버와 PC에서 만든 파일을 한 폴더에 모아 그 폴더를 줍니다. 폴더 안의 `.tsv` 파일을 모두 점검하며, 링크는 따라가지 않습니다. 파일 이름을 여러 개 적거나 `servers\web-*.tsv` 같은 패턴을 써도 됩니다.

```shell
uv run kisa-secmatch --inventory servers
```

- 맨 위에 서버별 요약과, 두 대 이상에서 올려야 하는 제품을 보여 줍니다. 서버 이름을 누르면 그 서버의 결과로 갑니다.
- KISA 공지와 Linux 취약점 자료는 서버가 여러 대여도 한 번만 받습니다.
- 읽지 못한 파일이 있으면 나머지만 점검하고 결과 화면에 알립니다. 이때 종료 코드는 3입니다.
- 7일보다 오래된 설치 목록과, 이름이 같은 서버가 여러 번 나오는 것도 알립니다.

## 결과 읽는 법

| 판정 | 뜻 |
|---|---|
| 업데이트 필요 | 설치한 버전이 취약한 범위에 있음 |
| 수정 버전이 아직 없음 | Linux 배포판이 아직 고치지 않음. Ubuntu는 영향을 조사하고 있는 것도 포함 |
| 확인 필요 | 자료가 없거나, 해석하지 못했거나, 서로 달라 판정하지 못함. **안전하다는 뜻이 아님** |
| 비교하지 못한 프로그램 | 이름 대응표에 없어 확인하지 않음. **안전하다는 뜻이 아님** |

Windows에서 비교하는 제품은 다음과 같습니다.

- **Microsoft:** Windows 10, Windows 11, Windows Server, Microsoft 365 앱(Office), Edge, Visual Studio Code, .NET Framework, WSL, OneDrive
- **그 밖의 제품:** Node.js, Java SE, 한컴오피스 2022, Python, Go, Git, Google Chrome

지원이 끝난 Windows는 새 취약점이 자료에 나오지 않아 "영향 없음"만 남습니다. 가장 최근 Microsoft 자료에 이 Windows가 없거나, 수정이 다른 Windows의 20%도 되지 않으면 "지원이 끝났을 수 있음"으로 알립니다. 같은 버전이라도 Enterprise가 지원 중이면 자료에 수정이 계속 나오므로, Home과 Pro는 Microsoft의 [서비스 정책](https://learn.microsoft.com/lifecycle/faq/windows)(Home·Pro 24개월, Enterprise·Education 36개월)으로 지원 기간을 계산합니다. Windows 10의 일반 버전은 연장 지원(ESU)을 받아야 안내한 업데이트를 설치할 수 있고, LTSC는 연장 지원 없이 받습니다.

Office는 Windows 11과 10의 Microsoft 365 앱만 비교합니다. Office LTSC, 2024, 2021 같은 영구 라이선스 제품은 "확인 필요"로 표시합니다.

제품별로 비교한 취약점 수는 결과 화면에 표시합니다. Microsoft가 아닌 제품은 [products.toml](src/kisa_secmatch/data/products.toml)에 추가할 수 있습니다.

## 외부로 보내는 것

설치 목록과 컴퓨터 이름은 보내지 않습니다. Grype도 취약점 자료를 받기만 하고, 패키지 목록은 이 PC 안에서 비교합니다. 자료를 받아 PC 안에서 비교합니다. 다만 관련된 CVE 번호를 하나씩 조회하므로, 자료를 제공하는 서버는 조회한 번호로 어떤 제품의 대략 어떤 버전을 쓰는지 짐작할 수 있습니다.

`data/` 폴더에는 설치 목록과 취약점 결과가 있으므로 공유하지 마세요.

## 개발

개발 규칙은 [CONTRIBUTING.md](CONTRIBUTING.md), 수집 결과 형식은 [INVENTORY-FORMAT.md](shared/INVENTORY-FORMAT.md)에 있습니다.

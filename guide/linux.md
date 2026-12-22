# Linux 서버 점검

서버에서 패키지 목록을 파일로 저장합니다. root 권한과 추가 설치가 필요 없습니다.

```shell
sh kisa-sec-collect.sh server.tsv
```

스크립트는 [collector/linux](../collector/linux/kisa-sec-collect.sh)에 있습니다. 만든 파일을 관제 노드로 옮겨 점검합니다.

```shell
uv run kisa-secmatch --inventory server.tsv --install-grype
```

Linux 판정에는 외부 프로그램 [Grype](https://github.com/anchore/grype) 0.122.1을 씁니다. `--install-grype`는 처음 한 번만 필요합니다. 공식 배포 파일(약 32MB)을 받아 공개된 SHA-256과 비교하고, 다르면 설치하지 않습니다. 관제 노드는 Windows(x86-64), Linux(x86-64, ARM64)에서 쓸 수 있습니다.

점검할 때마다 취약점 자료를 220MB쯤 받습니다. 압축을 풀면 약 3.6GB이며 점검이 끝나면 지웁니다. 여러 대를 한 번에 점검하면 한 번만 받습니다.

| 배포판 | 점검 |
|---|---|
| Ubuntu, Debian, Rocky | 배포판의 공식 보안 자료와 항목별로 대조해 확인함 (Ubuntu 커널은 제외) |
| RHEL, AlmaLinux | Rocky와 같은 Red Hat 자료로 비교. 이 배포판의 공식 자료와 대조하지는 않음. AlmaLinux의 모듈은 빌드 번호가 달라 "확인 필요"로 표시 |
| Oracle Linux, Amazon Linux, Fedora, CentOS | 버전을 비교하지 않음. 관련된 취약점을 찾으면 이미 고친 것도 "확인 필요"로 표시하며, 찾지 못하는 것도 있음 |
| openSUSE, Alpine 등 | 지원하지 않음. 수집할 때 알리고 멈춤 |

지원이 끝난 배포판은 결과 화면과 알림 메일에 알립니다. Ubuntu와 Debian은 Grype의 자료로, CentOS(6, 7, 8, 그리고 2027-05-31 뒤의 Stream 9)는 이 도구에 적어 둔 종료일로 판단합니다. 지원이 끝난 배포판은 새 취약점의 수정이 나오지 않으므로, 결과에 없어도 안전하다는 뜻이 아닙니다.

지원이 끝난 버전(Rocky 8의 PHP 8.0 모듈, Rocky 9의 Java 11 등)은 취약해도 배포판 자료에 나오지 않으므로 "확인 필요"로 표시합니다.

KISA 공지에 나온 취약점의 기록이 배포판 자료에 아예 없으면 같은 이름의 패키지를 "확인 필요"로 표시합니다.

배포판이 아닌 곳(nginx.org, PPA, EPEL 등)에서 받은 패키지는 버전을 비교하지 못합니다. KISA 공지에 나온 제품이면 "확인 필요"로 알려 주므로 공지의 버전과 직접 비교하세요.

[← README로](../README.md)

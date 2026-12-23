# 명령과 옵션

`kisa-secmatch`의 옵션과 종료 코드입니다. 알림 명령은 [notify.md](notify.md), 업로드 명령은 [upload.md](upload.md)에 있습니다.

## 점검

```shell
uv run kisa-secmatch                                      # 이 컴퓨터를 수집해 점검
uv run kisa-secmatch --inventory server.tsv               # 수집 결과 파일 하나
uv run kisa-secmatch --inventory servers                  # 폴더 안의 수집 결과 모두
uv run kisa-secmatch --uploads /srv/kisa-upload --notify --no-open   # 올라온 결과를 점검하고 알림
```

- `--inventory` 없이 실행하면 이 컴퓨터를 수집해 점검합니다. Windows는 PowerShell 수집 스크립트를, Linux는 sh 수집 스크립트를 씁니다(둘 다 관리자 권한이 필요 없음).
- 처음에는 공지를 1초에 한 건씩 받으므로 몇 분 걸립니다. 다음부터는 받은 자료를 다시 씁니다.
- 결과는 `data/report.html`에 저장됩니다. 실행할 때마다 화면 출력과 종료 코드가 `data/logs/날짜.log`에 남습니다(30일 보관). 정기 실행처럼 화면이 없을 때 이 기록으로 원인을 확인합니다.

## 옵션

| 옵션 | 뜻 |
|---|---|
| `--days 180` | 비교할 KISA 공지 기간. 기본값은 90일이며, 지난 공지의 취약점은 고치지 않았어도 결과에 나오지 않음 |
| `--inventory 경로` | 이 컴퓨터 대신 수집 결과 파일을 점검. Windows와 Linux의 결과 모두 가능. 파일을 여러 개 주거나 폴더를 주면 모두 점검해 한 화면에 모음 |
| `--uploads 폴더` | VM이 관제 노드에 올린 결과를 점검 ([upload.md](upload.md)). `--inventory`와 함께 쓸 수 있음 |
| `--install-grype` | Linux 판정에 쓰는 Grype를 받아 확인하고 설치 |
| `--data 폴더` | 결과와 받은 자료를 둘 폴더 |
| `--no-open` | 결과 화면을 열지 않음 |
| `--notify` | 지난 알림 이후 새로 생긴 취약점을 등록한 주소로 알림 ([notify.md](notify.md)) |
| `--version` | 이 도구의 버전 |

## 여러 대 점검

서버와 PC에서 만든 파일을 한 폴더에 모아 그 폴더를 줍니다. 폴더 안의 `.tsv` 파일을 모두 점검하며, 링크는 따라가지 않습니다. 파일 이름을 여러 개 적거나 `servers\web-*.tsv` 같은 패턴을 써도 됩니다.

- 맨 위에 서버별 요약과, 두 대 이상에서 올려야 하는 제품을 보여 줍니다. 서버 이름을 누르면 그 서버의 결과로 갑니다.
- KISA 공지와 Linux 취약점 자료는 서버가 여러 대여도 한 번만 받습니다.
- 읽지 못한 수집 결과가 있으면 나머지만 점검하고 결과 화면에 알립니다. 이때 종료 코드는 3입니다.
- 7일보다 오래된 설치 목록과, 이름이 같은 서버가 여러 번 나오는 것도 알립니다.

## 종료 코드

| 종료 코드 | 뜻 |
|---|---|
| 0 | 정상 |
| 1 | 그 밖의 오류 (`--data` 폴더를 만들거나 쓸 수 없음 등) |
| 3 | 수집 결과를 읽지 못함 |
| 4 | Grype 문제 |
| 5 | 알림 문제 (설정이 없거나, 받는 주소가 없거나, 보내지 못함) |
| 6 | 다른 점검이 같은 `--data` 폴더를 쓰고 있음 |

수집 결과를 일부 읽지 못했는데 알림도 보내지 못했으면 5를 돌려줍니다. 둘 다 출력에 적습니다.

보내는 스크립트(`kisa-sec-send`)의 종료 코드는 [upload.md](upload.md)에 있습니다.

[← README로](../README.md)

# 지원 OS

✅는 GitHub의 자동 시험이나 실제 실행으로 확인한 것입니다. "미시험"은 같은 방식이라 될 것으로 보지만 확인하지 않은 것입니다.

| 열 | 뜻 |
|---|---|
| 수집 | 설치 목록을 파일로 만듦 |
| 보내기 | 관제 노드에 SFTP로 올림 |
| 예약 실행 | 로그아웃하거나 재부팅해도 10분마다 스스로 돎 |
| 관제 노드 | 올라온 결과를 받고 점검함 |
| 판정 | 설치 버전을 취약점 자료와 비교하는 방법 ([linux.md](linux.md), [results.md](results.md)) |

| OS | 수집 | 보내기 | 예약 실행 | 관제 노드 | 판정 |
|---|---|---|---|---|---|
| Ubuntu 22.04, 24.04 | ✅ | ✅ | ✅ 타이머 | ✅ 24.04 | 공식 자료와 대조 |
| Ubuntu 20.04 | ✅ | ✅ | ✅ 타이머 | 미시험 | 같은 방식으로 비교 (이 버전은 대조 안 함) |
| Debian 12, 13 | ✅ | ✅ | ✅ 타이머 | ✅ 13 | 공식 자료와 대조 |
| Debian 11 | ✅ | ✅ | ✅ 타이머 | 미시험 | 같은 방식으로 비교 (이 버전은 대조 안 함) |
| Rocky 8, 9, 10 | ✅ | ✅ | ✅ 타이머 | ✅ 8, 9 | 공식 자료와 대조 |
| AlmaLinux 9 | ✅ | ✅ | ✅ 타이머 | 미시험 | Red Hat 자료로 비교 |
| Oracle Linux 9 | ✅ | ✅ | ✅ 타이머 | 미시험 | 확인 필요 |
| CentOS Stream 9 | ✅ | ✅ | ✅ 타이머 | 미시험 | 확인 필요 |
| CentOS 7 | ✅ | ✅ | ✅ cron | 지원 안 함 | 확인 필요 |
| AlmaLinux 8, Amazon Linux 2023 | ✅ | 미시험 | 미시험 | 미시험 | AlmaLinux는 Red Hat 자료, Amazon은 확인 필요 |
| Windows 11 | ✅ | ✅ | 미시험 | 미시험 | Microsoft 자료 |
| Windows Server 2022, 2025 | ✅ | ✅ | ✅ | ✅ | Microsoft 자료 |
| Windows 10, Server 2019 | 미시험 | 미시험 | 미시험 | 미시험 | Microsoft 자료 |

## 어디서 확인했나

- 컨테이너: Linux 배포판 12종에서 수집, 보내기, 예약 실행
- GitHub의 Windows Server 2022, 2025 머신: 수집, 보내기, 예약 실행, 관제 노드
- 가상 머신: SELinux가 켜진 Rocky 9 관제 노드, 실제 systemd(219)가 도는 CentOS 7의 예약 실행
- Windows 11: 실제 PC에서 수집과 보내기

## 지원이 끝난 OS

CentOS 7, Debian 11은 지원이 끝났고, Ubuntu 20.04는 무료 지원이 끝났습니다. 보내기와 점검은 되지만 새 취약점의 수정이 배포판 자료에 나오지 않을 수 있으니 업그레이드를 계획하세요. 결과 화면과 알림 메일에 지원 종료를 알립니다.

## 지원하지 않는 OS

openSUSE, Alpine, CentOS 6, Windows Server 2016 등은 지원하지 않습니다. openSUSE와 Alpine은 수집할 때 알리고 멈춥니다.

"미시험" OS에서 문제가 나오면 [deploy.md](deploy.md)의 "실제 서버에서만 알 수 있는 것"을 보세요.

[← README로](../README.md)

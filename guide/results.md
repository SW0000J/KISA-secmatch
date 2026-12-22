# 결과 읽는 법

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

제품별로 비교한 취약점 수는 결과 화면에 표시합니다. Microsoft가 아닌 제품은 [products.toml](../src/kisa_secmatch/data/products.toml)에 추가할 수 있습니다.

[← README로](../README.md)

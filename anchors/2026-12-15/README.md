# Control-record hash anchor

This repository is a timestamp anchor for hash-sealed records from NimadFlow's GEN28 research loop. The research agents in this loop work under human approval. Real orders, API-key connections and account access stay at 0 unless a human gives explicit approval.

- Only SHA-256 hashes are published here. No file contents are included.
- The commit time shows that the listed records existed no later than that time.
- A matching hash shows that a file has not changed since it was sealed. It does not show that the file's content is true or complete.
- `hashes.csv` lists each record's stage, the `.sha256` file it came from, that file's modification time (KST), the SHA-256 hash, and the target file name. The last row is the GEN28 directive ledger.
- `SHA256SUMS.txt` holds the SHA-256 hash of `hashes.csv`.

About NimadFlow: https://nimadflow.com/about

---

# 통제 기록 해시 앵커

이 저장소는 NimadFlow GEN28 연구 루프에서 해시로 봉인된 기록의 타임스탬프 앵커입니다. 이 루프의 연구 에이전트는 사람의 승인 아래에서 일합니다. 실제 주문, API 키 연결, 계좌 접근은 사람의 명시적 승인 없이는 0건으로 유지됩니다.

- 여기에는 SHA-256 해시만 올리며, 파일 내용은 포함하지 않습니다.
- 커밋 시각은 목록에 있는 기록이 그 시각 이전에 존재했음을 보여 줍니다.
- 해시가 일치하면 파일이 봉인 이후 바뀌지 않았음을 보여 줍니다. 다만 파일 내용이 사실이거나 빠짐이 없다는 것까지 증명하지는 않습니다.
- `hashes.csv`에는 각 기록의 단계, 출처 `.sha256` 파일, 그 파일의 수정 시각(KST), SHA-256 해시, 대상 파일명이 들어 있습니다. 마지막 행은 GEN28 지시 원장입니다.
- `SHA256SUMS.txt`에는 `hashes.csv`의 SHA-256 해시가 들어 있습니다.

NimadFlow 소개: https://nimadflow.com/about

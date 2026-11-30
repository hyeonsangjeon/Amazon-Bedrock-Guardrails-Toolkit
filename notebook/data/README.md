# Notebook Datasets (`AI Hub Dataset #71833`)

The two full raw CSV datasets (63.5 MB total, 200,000 rows each) derived from **AI Hub Dataset #71833** (*LLM 학습용 데이터 내 유해표현 검출 AI모델 학습용 데이터*) have been decoupled from `HEAD` to keep repository clones lightweight and respect AI Hub's redistribution license.

## Decoupled Full Datasets

| Dataset | Local Path | Rows | Size | SHA-256 |
| --- | --- | ---: | ---: | --- |
| `stage1` | `notebook/data/1.harmful_detection/stage1_data.csv` | 200,000 | 28,529,794 B | `76da1e35a55dfaf27f17ad461c2c46e163b6ee11fc606c022d3ab0f05ae75913` |
| `stage2` | `notebook/data/2.harmful_category_classification/stage2_data.csv` | 200,000 | 34,973,133 B | `0414999918f1232fae30c203ae5a52faf91cd60b2106bae7e6829759f15a53d4` |

- **Source:** [AI Hub Dataset #71833](https://www.aihub.or.kr/aihubdata/data/view.do?currMenu=115&topMenu=100&dataSetSn=71833)
- **Manifest:** `datasets/manifest.json`
- **Git restore commit (full clones only):** `e525a80dd6639cd5f41368353db59a400e2c5f17`

## Getting Data with `scripts/fetch_datasets.py`

All commands use Python's standard library only and verify CSV schemas and SHA-256 digests against `datasets/manifest.json`.

### 1. Offline / CI Sample Mode (Fastest)

Verify the committed synthetic samples (`datasets/samples/`) and optionally copy them into `notebook/data/` for quick local notebook runs:

```bash
python scripts/fetch_datasets.py sample
python scripts/fetch_datasets.py sample --copy-to-notebook
```

### 2. Import Downloaded AI Hub #71833 CSVs

View download instructions, or import your locally downloaded CSVs with schema and SHA-256 validation:

```bash
python scripts/fetch_datasets.py import
python scripts/fetch_datasets.py import \
  --stage1 /path/to/stage1_data.csv \
  --stage2 /path/to/stage2_data.csv
```

If you are using a revised AI Hub export with identical columns but a different digest, pass `--skip-sha256`.

### 3. Fetch from an Internal Mirror

Stream-download from an `https://`, `http://`, or `file://` mirror (verifying SHA-256 before atomic replacement):

```bash
python scripts/fetch_datasets.py fetch --base-url https://mirror.example.com/guardrails --dataset all
# Or set GUARDRAIL_DATASET_BASE_URL in your environment:
GUARDRAIL_DATASET_BASE_URL=https://mirror.example.com/guardrails python scripts/fetch_datasets.py fetch
```

### 4. Restore from Local Git History

If your clone has full history containing commit `e525a80dd6639cd5f41368353db59a400e2c5f17`:

```bash
python scripts/fetch_datasets.py restore-git --dataset all
```

### 5. Verify Dataset Integrity

```bash
python scripts/fetch_datasets.py verify --mode sample
python scripts/fetch_datasets.py verify --mode full
python scripts/fetch_datasets.py verify --mode all
```

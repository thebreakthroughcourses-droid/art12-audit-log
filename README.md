# art12-audit-log

## What it is

A student prototype in Python of a log for AI decisions. It makes changes detectable under the conditions below.

The EU AI Act's record-keeping rules inspired it: Article 12 (logging) and Articles 19 and 26(6) (keeping logs, generally for at least six months, though other laws can change this).

The demo's made-up loan decision is about Mei, an invented person.

## How it works

- Each entry has a hash (digital fingerprint) linked to the previous one.
- Checkpoints get Ed25519 public-key digital signatures. A copy goes to an outside "witness," here only a local file simulating an independent party.
- Checking the log needs the public key and the witness's checkpoints.
- Personal content is stored separately. The log keeps its salted hash (made with extra data mixed in).
- The library refuses to delete this content for 184 days, so this lock is never shorter than six calendar months. The lock alone does not show legal compliance.
- An extract for one decision hides other decisions' entry contents but keeps what is needed to check the chain.
- A plain-language report shows what was recorded and whether checks passed. If they fail, it shows no decision details.

## Who can see personal content

- `provider_admin`: yes.
- `affected_person`: only for decisions linked to them.
- `deployer_reviewer` and `auditor`: no.
- `market_surveillance_authority`: only with a case grant given to that named person.

Each role uses a token (digital pass). The access layer logs requests made through it, including refused ones.

## How to run it

Automated tests (CI) use Python 3.11 and 3.13.

These setup commands are for Mac or Linux.

```bash
git clone https://github.com/thebreakthroughcourses-droid/art12-audit-log
cd art12-audit-log
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python tests/test_art12.py
python attack_demo.py
python demo.py
```

Check the saved sample:

```bash
python -m art12log verify evidence/v2/sample_run/store evidence/v2/sample_run/public_key.pem evidence/v2/sample_run/witness/anchors.jsonl
python -m art12log report evidence/v2/sample_run/sample_bundle.json evidence/v2/sample_run/public_key.pem evidence/v2/sample_run/witness/anchors.jsonl
```

## What the tests show

35 tests pass. The attack demo catches all 8 of its attacks:

- changing a decision
- deleting an entry
- cutting off entries
- recalculating all hashes
- doing that and deleting local checkpoints
- cutting entries and their local checkpoints
- deleting personal data with no record
- deleting it early with an erasure record

Other attacks may not be caught. Current results: `evidence/v2/`. Files directly under `evidence/` are older.

## Limits

- Real protection needs someone else to control the witness.
- Entries after the latest outside checkpoint are not protected yet.
- It cannot show that logged information was true, a decision was fair, or every event was logged.
- An extract can hide a related entry, like a human override. Comparing it with the full log would reveal it.
- Tokens do not prove who a person is.
- People with direct file access can read data without the request being logged.
- The permanent log keeps names, decision IDs, case IDs and access reasons. These may contain personal data that cannot be erased.
- Extracts grow as the log grows.
- File locking for multiple writers does not work on Windows.
- Older-format logs do not work with this version.
- No outside expert has reviewed the code.

## Speed comparison

Both libraries were tested with 10,000 entries on the same Linux machine on 27 Nov 2026, before the lock changed from 180 to 184 days. The other library, `@systima/aiact-audit-log` 0.2.0, writes in batches of 100 without fsync (forcing each write to disk).

| Measure | This project (median of 7 runs) | Other library (5 runs) |
|---|---|---|
| Writes per second | About 1,200 with fsync on; 4,600 with it off | About 10,400 to 11,700 |
| Full check, in seconds | About 0.42 to 0.48 | 0.12 to 0.17 |
| Bytes per entry | 661 | 567 |

The other library was faster and used less space here, but work per entry was not identical. The attack tests were not run against it.

## AI use and license

I used Claude to write much of the code, including the latest fixes and tests. No license has been added yet.

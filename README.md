# AutoSecOps

Evidence-driven autonomous vulnerability validation and assisted code patching prototype (Academic MVP).

## Scope
- **CWE-89**: SQL Injection (`/users/search`)
- **CWE-78**: OS Command Injection (`/tools/echo-host`)
- **CWE-22**: Path Traversal (`/files/read`)

## Setup
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pytest -v
```

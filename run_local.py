from pathlib import Path
import os
import sys
import uvicorn

root=Path(__file__).resolve().parent
if not (root/'.env').exists():
    print('Create your local .env first: python setup_local.py')
    sys.exit(2)
os.chdir(root)
uvicorn.run('assembly.app:app',host='127.0.0.1',port=8080,log_level='warning',access_log=False)

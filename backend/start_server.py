import uvicorn
import sys
import os

os.chdir(os.path.dirname(os.path.abspath(__file__)))
port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
uvicorn.run("app.main:app", host="127.0.0.1", port=port)

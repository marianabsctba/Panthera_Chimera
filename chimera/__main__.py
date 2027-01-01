"""python -m chimera"""
import os

import uvicorn

from .api import criar_app

if __name__ == "__main__":
    uvicorn.run(criar_app(), host=os.environ.get("CHIMERA_HOST", "127.0.0.1"), port=int(os.environ.get("CHIMERA_PORTA", "8600")), server_header=False, log_level="warning")

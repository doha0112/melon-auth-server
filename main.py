from fastapi import FastAPI, HTTPException
import requests
from datetime import datetime

app = FastAPI()

# 1. 절대 유출되면 안 되는 보안 정보 (서버에만 보관)
FIREBASE_URL = "https://melon-bot-4653c-default-rtdb.firebaseio.com/.json"
SECRET_MAGIC_PREFIX = "0CD6766E9910FF0FED51610992AB97A2"

@app.get("/")
def read_root():
    return {"message": "보안 로직 서버가 정상 작동 중입니다."}

# [기능 1] HWID 기반 라이선스 인증
@app.get("/auth/{hwid}")
def authenticate_user(hwid: str):
    try:
        res = requests.get(FIREBASE_URL, timeout=5)
        db_data = res.json()
        if not db_data or hwid not in db_data:
            return {"status": "fail", "message": "미등록 PC입니다."}

        expire_date_str = db_data[hwid].strip()
        expire_date = datetime.strptime(expire_date_str, "%Y-%m-%d")
        
        if datetime.now() > expire_date:
            return {"status": "expired", "message": f"만료되었습니다. ({expire_date_str})"}

        return {"status": "success", "expire_date": expire_date_str}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

# [기능 2] 넷퍼넬 우회 키 조립 로직 (멜론 요청은 클라이언트가 하고, 서버는 암호만 붙여줌)
@app.get("/api/assemble_nf_key")
def assemble_netfunnel_key(raw_key: str):
    modified_key = raw_key
    if raw_key:
        if len(raw_key) >= 32:
            modified_key = SECRET_MAGIC_PREFIX + raw_key[32:]
        else:
            modified_key = SECRET_MAGIC_PREFIX
    return {"status": "success", "nf_key": modified_key}

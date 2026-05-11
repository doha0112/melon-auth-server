from fastapi import FastAPI, HTTPException
import requests
import time
import urllib.parse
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

# [기능 2] 넷퍼넬 우회 키 생성 로직 (클라이언트 대신 수행)
@app.get("/api/get_nf_key")
def generate_netfunnel_key(actid: str, userNo: str):
    session = requests.Session()
    unix_ts = int(time.time() * 1000)
    # 멜론 서버에 직접 요청
    url = f"https://zam.melon.com/ts.wseq?opcode=5101&nfid=0&sid=service_1&aid={actid}&js=yes&user_data={userNo}&prefix=NetFunnel.gRtype=5101;&{unix_ts}"
    
    try:
        res = session.get(url, timeout=5)
        text = res.text
        if "NetFunnel.gControl.result" in text:
            result_str = text.split("NetFunnel.gControl.result")[1].split(";")[0].replace("'", "").replace("=", "", 1)
            parts = result_str.split(":", 2)
            if len(parts) >= 3:
                params = dict(urllib.parse.parse_qsl(parts[2]))
                raw_key = params.get("key", "")
                
                # 서버 안에서 안전하게 키 조합 (SECRET_MAGIC_PREFIX 사용)
                modified_key = raw_key
                if raw_key:
                    if len(raw_key) >= 32:
                        modified_key = SECRET_MAGIC_PREFIX + raw_key[32:]
                    else:
                        modified_key = SECRET_MAGIC_PREFIX
                
                return {"status": "success", "nf_key": modified_key}
        return {"status": "fail"}
    except:
        return {"status": "error"}

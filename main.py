from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import requests
import time
import urllib.parse
from datetime import datetime, timedelta

app = FastAPI()

# 1. 절대 유출되면 안 되는 보안 정보 (서버에만 보관)
FIREBASE_URL = "https://melon-bot-4653c-default-rtdb.firebaseio.com/.json"
SECRET_MAGIC_PREFIX = "0CD6766E9910FF0FED51610992AB97A2"

# 2. 클라이언트-서버 통신용 데이터 모델
class NFRequest(BaseModel):
    actid: str
    userNo: str
    step: int
    response_text: str = ""

@app.get("/")
def read_root():
    return {"message": "보안 로직 서버가 정상 작동 중입니다."}

# [기능 1] HWID 기반 라이선스 인증 (한국 시간 패치 완료)
@app.get("/auth/{hwid}")
def authenticate_user(hwid: str):
    try:
        res = requests.get(FIREBASE_URL, timeout=5)
        db_data = res.json()
        if not db_data or hwid not in db_data:
            return {"status": "fail", "message": "미등록 PC입니다."}

        expire_date_str = db_data[hwid].strip()
        expire_date = datetime.strptime(expire_date_str, "%Y-%m-%d")
        
        # 한국 시간(KST)으로 정확히 계산
        kst_now = datetime.utcnow() + timedelta(hours=9)
        
        if kst_now > expire_date:
            return {"status": "expired", "message": f"만료되었습니다. ({expire_date_str})"}

        return {"status": "success", "expire_date": expire_date_str}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

# [기능 2] 넷퍼넬 우회 완벽 통제 로직 (클라이언트는 시키는 대로만 함)
@app.post("/api/nf_orchestrator")
def nf_orchestrator(req: NFRequest):
    try:
        # Step 1: 최초 접속 주소 발급
        if req.step == 1:
            unix_ts = int(time.time() * 1000)
            url = f"https://zam.melon.com/ts.wseq?opcode=5101&nfid=0&sid=service_1&aid={req.actid}&js=yes&user_data={req.userNo}&prefix=NetFunnel.gRtype=5101;&{unix_ts}"
            return {"action": "call_url", "url": url, "next_step": 2}

        # Step 2: 클라이언트가 멜론에서 받아온 데이터를 해독하고 조치
        if req.step == 2:
            text = req.response_text
            if "NetFunnel.gControl.result" in text:
                result_str = text.split("NetFunnel.gControl.result")[1].split(";")[0].replace("'", "").replace("=", "", 1)
                parts = result_str.split(":", 2)
                if len(parts) >= 3:
                    status = parts[1]
                    params = dict(urllib.parse.parse_qsl(parts[2]))
                    raw_key = params.get("key", "")

                    # 암호문 조립은 무조건 서버에서 안전하게 수행
                    modified_key = raw_key
                    if raw_key:
                        if len(raw_key) >= 32:
                            modified_key = SECRET_MAGIC_PREFIX + raw_key[32:]
                        else:
                            modified_key = SECRET_MAGIC_PREFIX

                    if status in ["200", "300"]:
                        # 대기열 통과 성공 -> 프리패스 키 지급
                        return {"action": "done", "key": modified_key}
                    else:
                        # 대기열 남음 -> 몇 초 대기 후 다시 확인하라고 지시
                        nwait = int(params.get("nwait", "0"))
                        unix_ts = int(time.time() * 1000)
                        url = f"https://zam.melon.com/ts.wseq?opcode=5002&nfid=0&sid=service_1&aid={req.actid}&js=yes&user_data={req.userNo}&key={modified_key}&prefix=NetFunnel.gRtype=5002;&{unix_ts}"
                        sleep_time = 1 if nwait < 20 else 3
                        return {"action": "wait_and_call", "url": url, "sleep": sleep_time, "next_step": 2}
            
            # 멜론 서버 오류 시
            return {"action": "error"}
    except Exception:
        return {"action": "error"}

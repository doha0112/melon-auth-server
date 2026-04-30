from fastapi import FastAPI, HTTPException
import requests
from datetime import datetime

# FastAPI 앱 생성
app = FastAPI()

# 봇 프로그램에 숨겨져 있던 파이어베이스 URL을 서버로 가져옵니다.
# 이제 해커가 봇을 뜯어도 이 주소를 알 수 없습니다.
FIREBASE_URL = "https://melon-bot-4653c-default-rtdb.firebaseio.com/.json"

@app.get("/")
def read_root():
    return {"message": "인증 서버가 정상적으로 작동 중입니다."}

@app.get("/auth/{hwid}")
def authenticate_user(hwid: str):
    try:
        # 1. 서버가 파이어베이스에서 데이터를 가져옵니다.
        res = requests.get(FIREBASE_URL, timeout=5)
        db_data = res.json()
        
        if not db_data:
            return {"status": "error", "message": "DB 데이터가 없습니다."}

        # 2. 요청받은 HWID가 DB에 존재하는지 확인합니다.
        if hwid not in db_data:
            return {"status": "fail", "message": "미등록 PC입니다."}

        # 3. 날짜 만료 여부를 검증합니다.
        expire_date_str = db_data[hwid].strip()
        expire_date = datetime.strptime(expire_date_str, "%Y-%m-%d")
        
        if datetime.now() > expire_date:
            return {"status": "expired", "message": f"이용 기간이 만료되었습니다. ({expire_date_str})"}

        # 4. 모든 검증을 통과하면 성공 메시지를 보냅니다.
        return {
            "status": "success", 
            "expire_date": expire_date_str,
            "message": "인증 성공"
        }

    except Exception as e:
        raise HTTPException(status_code=500, detail=f"서버 내부 오류: {str(e)}")
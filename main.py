from fastapi import FastAPI
from jwt_authorization import router as jwt_router

app = FastAPI()
app.include_router(jwt_router)

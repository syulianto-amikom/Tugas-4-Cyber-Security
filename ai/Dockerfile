FROM python:3.11-slim
RUN pip install --no-cache-dir scikit-learn==1.5.2 fastapi==0.115.5 uvicorn==0.32.1 joblib==1.4.2
WORKDIR /app
CMD ["uvicorn","app:app","--host","0.0.0.0","--port","8000"]

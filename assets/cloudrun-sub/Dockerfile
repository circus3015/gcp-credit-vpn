FROM python:3.12-slim
RUN pip install --no-cache-dir tzdata
WORKDIR /app
COPY app.py /app/app.py
ENV PYTHONUNBUFFERED=1
CMD ["python3", "/app/app.py"]

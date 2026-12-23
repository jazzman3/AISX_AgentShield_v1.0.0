FROM python:3.12-slim
RUN useradd --create-home --uid 10001 shield
WORKDIR /app
COPY requirements*.txt ./
RUN pip install --no-cache-dir -r requirements-enterprise.txt
COPY shield ./shield
COPY static ./static
RUN mkdir /app/state && chown 10001:10001 /app/state
USER 10001
ENV PYTHONUNBUFFERED=1 SHIELD_DB=/app/state/shield.db
EXPOSE 8000
CMD ["uvicorn","shield.app:app","--host","0.0.0.0","--port","8000"]

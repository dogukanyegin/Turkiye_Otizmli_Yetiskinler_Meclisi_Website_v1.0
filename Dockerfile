FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt /app/
RUN pip install --no-cache-dir -r requirements.txt && useradd --system --create-home --uid 10001 meclis
COPY assembly /app/assembly
RUN mkdir -p /app/data && chown -R meclis:meclis /app/data
USER meclis
EXPOSE 8080
CMD ["uvicorn","assembly.app:app","--host","0.0.0.0","--port","8080","--proxy-headers","--forwarded-allow-ips","*"]

# wrapper ของ Matthew: Playwright + จอจำลอง + noVNC
FROM python:3.11-slim-bookworm

ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 DISPLAY=:99

RUN apt-get update \
 && apt-get install -y --no-install-recommends xvfb x11vnc novnc websockify fonts-thai-tlwg libatomic1 \
 && rm -rf /var/lib/apt/lists/*
RUN ln -s /usr/share/novnc/vnc.html /usr/share/novnc/index.html

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt && playwright install --with-deps chromium
COPY matthew_wrapper.py matthew_probe.py ./

# session และ log ใช้ path สัมพัทธ์ จึงรันจาก /data (volume)
WORKDIR /data
EXPOSE 8100 6080
CMD ["sh", "-c", "rm -f /tmp/.X99-lock; Xvfb :99 -screen 0 1280x800x24 & sleep 1; x11vnc -display :99 -forever -shared -localhost -nopw -rfbport 5900 & websockify --web /usr/share/novnc 6080 localhost:5900 & exec uvicorn matthew_wrapper:app --app-dir /app --host 0.0.0.0 --port 8100"]
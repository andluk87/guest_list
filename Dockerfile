FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
RUN useradd --uid 10001 --create-home guestlist && install -d -o guestlist -g guestlist -m 700 /data && touch /data/.keep && chown guestlist:guestlist /data/.keep
COPY --chown=guestlist:guestlist guestapp ./guestapp
USER guestlist
ENV PYTHONUNBUFFERED=1
EXPOSE 3000
CMD ["python", "-m", "guestapp"]

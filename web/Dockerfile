FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . /app

# Log, export and backup folders.
RUN mkdir -p /var/log/canteencard /app/exports /app/backups \
    && touch /var/log/canteencard/app.log \
    && printf 'receipt,kind,amount\n1,transfer,4.50\n2,topup,20.00\n' > /app/exports/transactions-2026-11.csv \
    && chmod 0750 /var/log/canteencard /app/exports /app/backups \
    && chmod 0640 /var/log/canteencard/app.log /app/exports/transactions-2026-11.csv

EXPOSE 5000

CMD ["python", "app.py"]

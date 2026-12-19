FROM python:3.11-slim-bookworm

WORKDIR /app
COPY requirements.txt requirements-dev.txt ./
RUN pip install --no-cache-dir -r requirements-dev.txt

COPY . .
EXPOSE 5000
CMD ["python3", "-m", "flask", "--app", "tallycairn", "run", "--host", "0.0.0.0", "--port", "5000"]

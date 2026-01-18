FROM ubuntu:latest

RUN apt-get update && apt-get install -y python3 python3-pip wget

WORKDIR /app

COPY server.py .

COPY python_file.py .
RUN chmod +x python_file.py

COPY attack.sh .
RUN chmod +x attack.sh

CMD ["python3", "server.py"]

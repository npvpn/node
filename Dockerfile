ARG PYTHON_VERSION=3.12
ARG XRAY_VERSION=latest

FROM python:$PYTHON_VERSION-slim AS build

ARG XRAY_VERSION

ENV PYTHONUNBUFFERED=1

WORKDIR /code

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential curl unzip gcc python3-dev libpq-dev \
    && curl -fsSL --retry 4 --connect-timeout 15 --max-time 120 https://raw.githubusercontent.com/Gozargah/Marzban-scripts/master/install_latest_xray.sh -o /tmp/install-xray.sh \
    && bash /tmp/install-xray.sh "$XRAY_VERSION" \
    && test "$(xray version | awk 'NR==1 {print $2}')" = "26.10.21" \
    && test -s /usr/local/share/xray/geoip.dat \
    && test -s /usr/local/share/xray/geosite.dat \
    && rm -rf /var/lib/apt/lists/*

COPY ./requirements.txt /code/
RUN python3 -m pip install --upgrade pip setuptools \
    && pip install --no-cache-dir --upgrade -r /code/requirements.txt

FROM python:$PYTHON_VERSION-slim

ENV PYTHON_LIB_PATH=/usr/local/lib/python${PYTHON_VERSION%.*}/site-packages
WORKDIR /code

RUN apt-get update \
    && apt-get install -y --no-install-recommends haproxy \
    && rm -rf /var/lib/apt/lists/* $PYTHON_LIB_PATH/*

COPY --from=build $PYTHON_LIB_PATH $PYTHON_LIB_PATH
COPY --from=build /usr/local/bin /usr/local/bin
COPY --from=build /usr/local/share/xray /usr/local/share/xray

COPY . /code

CMD ["bash", "-c", "python main.py"]
FROM python@sha256:623674a14ef93d052bb9b0de4dbf5f28eb578a35263838941cc8aa43213c1487
COPY wheels/ /opt/wheels/
COPY requirements.lock /opt/requirements.lock
RUN python -I -m pip --isolated install --no-index --find-links=/opt/wheels \
    --no-deps --require-hashes --only-binary=:all: --no-cache-dir --no-compile \
    --target=/opt/vendor -r /opt/requirements.lock
COPY project/ /opt/project/
RUN mkdir -p /evidence && chmod 0755 /evidence
ENV PYTHONDONTWRITEBYTECODE=1
WORKDIR /opt/project
USER 65532:65532
ENTRYPOINT ["python","-I","-S","-B","-X","utf8","/opt/project/verification/e1_acceptance_v18/collect_once.py"]

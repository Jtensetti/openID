# Download exact reviewed artifacts with BuildKit; pip never downloads them.
FROM scratch AS python-wheels
ADD --checksum=sha256:6667a0c21d48dc125dbba88444bc8a601ce881a99341a0e6169f9333898e620d https://files.pythonhosted.org/packages/be/bc/40dffae3238ef8d3415393132751fe2c88e8663ef84a31f0950e439ed2d5/boto3-1.43.115-py3-none-any.whl /wheels/boto3-1.43.115-py3-none-any.whl
ADD --checksum=sha256:9ceda640c868bc15f5399129e8cfdef8cbb4b350e8a99547c9b5f477cfb9619a https://files.pythonhosted.org/packages/77/2d/4b6b6f5704d1ec9b412c1dd9700bda0c315619dbac4a21418180a81a2780/botocore-1.43.115-py3-none-any.whl /wheels/botocore-1.43.115-py3-none-any.whl
ADD --checksum=sha256:a5663118de4908c91729bea0acadca56526eb2698e83de10cd116ae0f4e97c64 https://files.pythonhosted.org/packages/14/2f/967ba146e6d58cf6a652da73885f52fc68001525b4197effc174321d70b4/jmespath-1.1.0-py3-none-any.whl /wheels/jmespath-1.1.0-py3-none-any.whl
ADD --checksum=sha256:a8b2bc7bffae282281c8140a97d3aa9c14da0b136dfe83f850eea9a5f7470427 https://files.pythonhosted.org/packages/ec/57/56b9bcc3c9c6a792fcbaf139543cee77261f3651ca9da0c93f5c1221264b/python_dateutil-2.9.0.post0-py2.py3-none-any.whl /wheels/python_dateutil-2.9.0.post0-py2.py3-none-any.whl
ADD --checksum=sha256:24eb7535804306355e31c952a90022bf5b2f9d760f9a11062c7493a217c08553 https://files.pythonhosted.org/packages/e2/a4/88f9e10498759121060b8050a1554753dfc04df39bbbcc7aad9ecc8d9440/s3transfer-0.19.3-py3-none-any.whl /wheels/s3transfer-0.19.3-py3-none-any.whl
ADD --checksum=sha256:4721f391ed90541fddacab5acf947aa0d3dc7d27b2e1e8eda2be8970586c3274 https://files.pythonhosted.org/packages/b7/ce/149a00dd41f10bc29e5921b496af8b574d8413afcd5e30dfa0ed46c2cc5e/six-1.17.0-py2.py3-none-any.whl /wheels/six-1.17.0-py2.py3-none-any.whl
ADD --checksum=sha256:0cf3cae568d36aa9576b28dfb35f11328f1cb974ca7647d9475ebb86c75ac6e3 https://files.pythonhosted.org/packages/92/9d/c4e665119135114480843e7ab388fa94d8480650450e6f8e26b70d323a4c/urllib3-2.8.0-py3-none-any.whl /wheels/urllib3-2.8.0-py3-none-any.whl
ADD --checksum=sha256:bd249d0b3f7972f7432f0a6b6ff3b3ee2d129f70cd1ff6c09a9dd9e29a2b88e3 https://files.pythonhosted.org/packages/fe/85/7522a52e5e2f42faf1a129113ab63e548c42e103e9af395b7bfe65e403e2/gunicorn-26.2.0-py3-none-any.whl /wheels/gunicorn-26.2.0-py3-none-any.whl
ADD --checksum=sha256:a1db9f7148b06a28606767efaca51fa6f9398c5c0a3810519be69d7000bdb631 https://files.pythonhosted.org/packages/4e/de/748bd7609c71cae5d737f0ba9192f19329f70180ecda8fff3cac02c5abe3/psycopg-3.3.6-py3-none-any.whl /wheels/psycopg-3.3.6-py3-none-any.whl
ADD --checksum=sha256:1679a1cb93fbe5a6d1fd58d82cbddcc6fcb8c61446ba7cae6eb2a7b19bc585de https://files.pythonhosted.org/packages/0a/42/948bb3d2617795093512613fd96ba380e922992c7908fbc073858147d196/psycopg_binary-3.3.6-cp312-cp312-manylinux2014_x86_64.manylinux_2_17_x86_64.whl /wheels/psycopg_binary-3.3.6-cp312-cp312-manylinux2014_x86_64.manylinux_2_17_x86_64.whl
ADD --checksum=sha256:9b9cd6a4fcec47a410f7e82d408540e7f77b478509e91b44c1a5457a13e5ff37 https://files.pythonhosted.org/packages/5d/b4/452c6607a0f479465cd8a9b0d9956919fcb150050c1f83f9f11e6b8ee8dc/psycopg_pool-3.3.3-py3-none-any.whl /wheels/psycopg_pool-3.3.3-py3-none-any.whl
ADD --checksum=sha256:16e64e0716c14960108e85d853062c9e8bba5ca8252c0b4d0231b9df4060ff4f https://files.pythonhosted.org/packages/dd/b8/d2d6d731733f51684bbf76bf34dab3b70a9148e8f2cef2bb544fccec681a/qrcode-8.2-py3-none-any.whl /wheels/qrcode-8.2-py3-none-any.whl
ADD --checksum=sha256:481caa481374e813c1b176ada14e97f1f67a4539ce9cfeb3f350d78d6370c2e8 https://files.pythonhosted.org/packages/49/d3/b8441a820a491ddfc024b0b0cf0393375b75ea13866d9c66727e54c2fc80/typing_extensions-4.16.0-py3-none-any.whl /wheels/typing_extensions-4.16.0-py3-none-any.whl

# Debian trixie-security plus the versioned liblzma5 update from sid, Linux amd64.
FROM scratch AS debian-security-updates
ADD --checksum=sha256:90a74c66778460125de9ad0858edb122567177f60c0a6d7ec37bbb563a392dc4 https://snapshot.debian.org/file/e628c32af67f3394be9bb0c8735e78ce6b9e8c6e /updates/liblzma5.deb
ADD --checksum=sha256:0637cf06d62cb22ef7b285b2e9b43a2ad6c27efcd6cc477e4b17115ded573031 https://snapshot.debian.org/file/fa5bd984000b45d427c04253b3c028aed24fb1dd /updates/libssl3t64.deb
ADD --checksum=sha256:23a6f8a774d5dceda5f759b4ecdcdd652dfbefbf8271912e6a7ab0ee3250dc75 https://snapshot.debian.org/file/438e6410ee403c5787b8d4f737a4e8bbe607f287 /updates/libzstd1.deb
ADD --checksum=sha256:5573474d7bdfab60b27abdb6cbd5c5d4bf898e86d17fd8956eed6a4ebf1a4246 https://snapshot.debian.org/file/0f1ee1102d234e10e51a47312328f83214f66c7b /updates/login.defs.deb
ADD --checksum=sha256:e525d011b6f9911b831260b9204e421c0fc1c3bf007b0070d4928ee7f7f4b890 https://snapshot.debian.org/file/5f2e3e4a4e480b055d4d1401b512ddf2d43a4666 /updates/openssl.deb
ADD --checksum=sha256:15c713d20c7a6793d71cd1fc701410d4dd263ca4dd993361387dce1d48bb0bda https://snapshot.debian.org/file/d96d967966ba0cffff5ddb36182e8c4c8ccbc140 /updates/openssl-provider-legacy.deb
ADD --checksum=sha256:e7f364ab275542ba9cfdf0c6bec9276fbac3ef6fe27d3a65674bd29ba3d32096 https://snapshot.debian.org/file/e1709d2092267bca31d0b71949ffef734aeacfdf /updates/passwd.deb

FROM python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS build-tools

FROM build-tools AS python-base
RUN --network=none --mount=type=bind,from=debian-security-updates,source=/updates,target=/tmp/debian-security \
    DEBIAN_FRONTEND=noninteractive dpkg --install /tmp/debian-security/*.deb \
    && audit=$(dpkg --audit) && test -z "$audit"
ENV LOCALDOMAIN="" LANG=C.UTF-8 LC_ALL=C.UTF-8 LANGUAGE=""
COPY deployment/build/python-runtime.lock.json /usr/share/doc/openid-python/build-lock.json
ADD --checksum=sha256:fd7f4dfa8190e014013b9f08f3e973f4e4c26ffd179a204895533a7254813a70 https://files.pythonhosted.org/packages/3f/06/3e4420302363fbb71be3c7f35ce042f54bfca330e3e66b3a2e3c4cca579f/pip-26.2.2-py3-none-any.whl /tmp/pip-26.2.2-py3-none-any.whl
COPY deployment/build/install_build_pip.py /tmp/install_build_pip.py
RUN --network=none ["python", "/tmp/install_build_pip.py"]

FROM node:24.22.1-bookworm-slim@sha256:55fb5f5a527ea2c5c4a95f963e48ef90aa38c7b346054fdc8ee9957a2b55d205 AS node
FROM python-base
LABEL org.opencontainers.image.source="https://github.com/Jtensetti/openID"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/LICENSE /usr/share/doc/nodejs/LICENSE
WORKDIR /app/verification
COPY verification/http_transport.py verification/aws_client.py ./
COPY verification/aws_credential_process.py verification/aws_credential_rotate.py ./
COPY verification/cluster-requirements.lock verification/runtime-requirements.lock verification/rp-requirements.lock ./
COPY deployment/aws/requirements.lock /app/aws-requirements.lock
COPY deployment/build/python-wheels.lock.json /usr/share/doc/openid-python/python-wheels.lock.json
RUN --network=none --mount=type=bind,from=python-wheels,source=/wheels,target=/wheels ["python", "-m", "pip", "--isolated", "--disable-pip-version-check", "install", "--no-index", "--find-links=/wheels", "--no-cache-dir", "--require-hashes", "--only-binary=:all:", "--report=/usr/share/doc/openid-python/wheel-installation.json", "-r", "cluster-requirements.lock", "-r", "runtime-requirements.lock", "-r", "rp-requirements.lock", "-r", "/app/aws-requirements.lock"]
RUN --network=none ["python", "-c", "from pathlib import Path; Path('/usr/share/doc/openid-python/wheel-profile.txt').write_text('registry\\n')"]
COPY verification/cluster_bridge.py verification/federation.py verification/federation_parties.py verification/cluster_serve.py verification/cluster_operator.py verification/postgres.py verification/transit.py verification/maintenance.py verification/monitor.py verification/runtime.py verification/biometric_worker.py verification/serve.py verification/native.py verification/wallet.py verification/identity.py verification/passport_policy.py verification/crypto_runtime.py ./
COPY verification/crypto-worker.mjs verification/device-signature.mjs verification/profile-crypto.mjs ./
COPY verification/licenses /app/licenses
COPY deployment/aws/licenses /app/licenses/aws
COPY deployment/aws/THIRD_PARTY.md deployment/aws/sbom.cdx.json /app/licenses/aws/
COPY verification/THIRD_PARTY.md /app/licenses/components.md
COPY deployment/cluster/probe.py ./probe.py
COPY verification/cluster_recovery.py verification/audit_archive.py verification/sqlite_retention.py ./
COPY verification/subject_access.py verification/postgres_subject_access.py ./
COPY verification/erasure_policy.py verification/subject_erasure.py verification/recovery_binding.py ./
COPY verification/ingress_client.py verification/ipc_support.py ./
COPY verification/enrollment_policy.py verification/acceptance_journal.py verification/consent_retention.py ./
COPY verification/federation_config.py verification/registry_binding.py verification/postgres_continuity.py verification/revocation.py verification/notices.py verification/notice_ipc.py verification/continuity_operator.py ./
COPY verification/image_input.py ./
COPY verification/bounded_process.py verification/profile_worker.py verification/worker_confinement.py ./
COPY deployment/cluster/schema.sql /app/deployment/cluster/schema.sql
COPY deployment/build/remove_build_pip.py /tmp/remove_build_pip.py
RUN --network=none ["python", "-c", "import runpy; from pathlib import Path; runpy.run_path('/tmp/remove_build_pip.py', run_name='__main__'); Path('/tmp/remove_build_pip.py').unlink()"]
COPY deployment/build/runtime_hardening.py deployment/build/runtime-policy.json /runtime-build/
RUN --network=none ["python", "/runtime-build/runtime_hardening.py", "apply"]
COPY deployment/build/file_privileges.py /tmp/file_privileges.py
RUN --network=none ["python", "-c", "import runpy, sys; from pathlib import Path; sys.argv = ['/tmp/file_privileges.py', 'apply']; runpy.run_path('/tmp/file_privileges.py', run_name='__main__'); Path('/tmp/file_privileges.py').unlink()"]
USER 10001:10001
HEALTHCHECK --interval=15s --timeout=6s --start-period=30s --retries=3 CMD ["python","probe.py","/srv/openid/runtime.json"]
ENTRYPOINT ["python","cluster_serve.py"]
CMD ["--config","/srv/openid/runtime.json"]

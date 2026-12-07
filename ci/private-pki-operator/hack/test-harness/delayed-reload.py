"""Measure root rotation with delayed trust-store and serving-certificate reloads.

Run with Python 3, Go (see go.mod), Docker, kind, kubectl, and Helm on PATH.
Creates and removes a dedicated kind cluster. TLS handshakes run locally, using
the synthetic leaf Secret and distributed Bundle read from that cluster.
"""

import base64
import concurrent.futures
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
from urllib.parse import urlencode
import uuid


OPERATOR = Path(__file__).resolve().parents[2]
TRUST_NS = "cert-manager"
WORKLOAD_NS = "pki-reload-test"
ROOT = "reload-root"
INTERMEDIATE = "reload-intermediate"
LEAF = "reload-leaf"
ROTATION = "reload-root"
STAGING = "reload-staging"
BUNDLE = "reload-trust"
HOST = "reload.example.test"
BUNDLE_KEY = "ca.crt"


def resource(api_version, kind, name, namespace=None, **fields):
    metadata = {"name": name}
    if namespace:
        metadata["namespace"] = namespace
    return {"apiVersion": api_version, "kind": kind, "metadata": metadata, **fields}


def certificate(name, namespace, issuer, issuer_kind, duration, is_ca=False):
    spec = {
        "secretName": name,
        "duration": duration,
        "privateKey": {"algorithm": "ECDSA", "rotationPolicy": "Always"},
        "issuerRef": {"name": issuer, "kind": issuer_kind, "group": "cert-manager.io"},
        "isCA": is_ca,
    }
    spec.update({"commonName": name} if is_ca else {"dnsNames": [HOST]})
    return resource("cert-manager.io/v1", "Certificate", name, namespace, spec=spec)


def fixture():
    namespace = resource("v1", "Namespace", WORKLOAD_NS)
    namespace["metadata"]["labels"] = {"pki-reload-test": "enabled"}
    return [
        namespace,
        resource("cert-manager.io/v1", "Issuer", "reload-selfsigned", TRUST_NS,
                 spec={"selfSigned": {}}),
        certificate(ROOT, TRUST_NS, "reload-selfsigned", "Issuer", "720h", is_ca=True),
        resource("cert-manager.io/v1", "ClusterIssuer", ROOT, spec={"ca": {"secretName": ROOT}}),
        certificate(INTERMEDIATE, TRUST_NS, ROOT, "ClusterIssuer", "360h", is_ca=True),
        resource("cert-manager.io/v1", "ClusterIssuer", INTERMEDIATE,
                 spec={"ca": {"secretName": INTERMEDIATE}}),
        certificate(LEAF, WORKLOAD_NS, INTERMEDIATE, "ClusterIssuer", "24h"),
    ]


def anchors(pem):
    certs = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pem, re.S)
    return {ssl.PEM_cert_to_DER_cert(cert) for cert in certs}


def client_context(pem):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cadata=pem)
    return context


def server_context(workdir, cert, key):
    cert_path = workdir / "server.pem"
    key_path = workdir / "server.key"
    cert_path.write_text(cert)
    key_path.touch(mode=0o600)
    key_path.write_text(key)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    return context


def check_handshake(client, server, *, trusted):
    def respond(sock):
        with server.wrap_socket(sock, server_side=True) as conn:
            conn.sendall(b"x")

    left, right = socket.socketpair()
    with left, right, concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        left.settimeout(5)
        right.settimeout(5)
        response = pool.submit(respond, left)
        try:
            with client.wrap_socket(right, server_hostname=HOST) as conn:
                if conn.recv(1) != b"x":
                    raise RuntimeError("The TLS server sent an unexpected reply")
        except ssl.SSLCertVerificationError as client_error:
            if trusted or client_error.verify_code not in (19, 20, 21):
                raise
            try:
                response.result()
            except ssl.SSLError:
                return
            raise RuntimeError("The TLS server unexpectedly completed the rejected handshake")
        response.result()
        if not trusted:
            raise RuntimeError("The handshake accepted a chain issued by an untrusted CA")


def wait_for(description, poll, timeout=180):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = poll()
        if value is not None:
            return value
        time.sleep(1)
    raise RuntimeError(f"Timed out waiting for {description}")


class Cluster:
    def __init__(self, workdir):
        self.name = f"pki-reload-{uuid.uuid4().hex[:8]}"
        self.kubeconfig = workdir / "kubeconfig"
        self.env = {**os.environ, "KUBECONFIG": str(self.kubeconfig)}

    def run(self, *args, data=None, capture=False, cwd=None, timeout=360):
        return subprocess.run(
            args, input=data, text=True, check=True, stdout=subprocess.PIPE if capture else None,
            env=self.env, cwd=cwd, timeout=timeout,
        ).stdout

    def apply(self, *objects):
        self.run("kubectl", "apply", "-f", "-",
                 data=json.dumps({"apiVersion": "v1", "kind": "List", "items": objects}))

    def get(self, kind, name, namespace=None):
        scope = ("-n", namespace) if namespace else ()
        return json.loads(self.run("kubectl", *scope, "get", kind, name, "-o", "json",
                                   "--ignore-not-found", "--request-timeout=8s", capture=True) or "null")

    def secret(self, name, namespace, *keys):
        secret = self.get("secret", name, namespace)
        if secret is None:
            return None
        return tuple(base64.b64decode(secret["data"][key]).decode() for key in keys)

    def bundle(self):
        return self.get("configmap", BUNDLE, WORKLOAD_NS)

    def install(self):
        self.run("kind", "create", "cluster", "--name", self.name, "--kubeconfig",
                 str(self.kubeconfig), "--wait", "180s")
        self.run("helm", "install", "cert-manager", "oci://quay.io/jetstack/charts/cert-manager",
                 "--version", "v1.21.1", "--namespace", TRUST_NS, "--create-namespace",
                 "--set", "crds.enabled=true", "--wait", "--timeout", "4m")
        self.run("helm", "install", "trust-manager", "oci://quay.io/jetstack/charts/trust-manager",
                 "--version", "v0.24.0", "--namespace", TRUST_NS,
                 "--set", f"app.trust.namespace={TRUST_NS}", "--wait", "--timeout", "4m")
        self.run("kubectl", "apply", "-f", str(OPERATOR / "config" / "crd" / "bases"))

    def prepare_rotation(self):
        self.apply(*fixture())
        self.run("kubectl", "-n", WORKLOAD_NS, "wait", "certificate", LEAF,
                 "--for=condition=Ready", "--timeout=150s")
        old_root, = self.secret(ROOT, TRUST_NS, "tls.crt")
        self.apply(
            resource("v1", "ConfigMap", STAGING, TRUST_NS, data={BUNDLE_KEY: old_root}),
            resource("trust.cert-manager.io/v1alpha1", "Bundle", BUNDLE, spec={
                "sources": [{"configMap": {"name": STAGING, "key": BUNDLE_KEY}}],
                "target": {
                    "configMap": {"key": BUNDLE_KEY},
                    "namespaceSelector": {"matchLabels": {"pki-reload-test": "enabled"}},
                },
            }),
            resource("platform.adaptive-enforcement-lab.com/v1alpha1", "PKIRotation", ROTATION, spec={
                "rootCA": {"certificateName": ROOT, "certificateNamespace": TRUST_NS},
                "trustBundle": {"name": BUNDLE,
                                "stagingConfigMap": {"name": STAGING, "namespace": TRUST_NS}},
            }),
        )
        return old_root

    def renew_root(self):
        cert = self.get("certificate", ROOT, TRUST_NS)
        conditions = [item for item in cert["status"]["conditions"] if item["type"] != "Issuing"]
        conditions.append({"type": "Issuing", "status": "True", "reason": "ManuallyTriggered",
                           "message": "Renew the synthetic root for the delayed-reload test"})
        self.run("kubectl", "-n", TRUST_NS, "patch", "certificate", ROOT, "--subresource=status",
                 "--type=merge", "-p", json.dumps({
                     "metadata": {"resourceVersion": cert["metadata"]["resourceVersion"]},
                     "status": {"conditions": conditions},
                 }))

    def observe_overlap(self, start, end, expected):
        query = urlencode({
            "watch": "true", "fieldSelector": f"metadata.name={BUNDLE}",
            "resourceVersion": start, "timeoutSeconds": 10,
        })
        raw = self.run("kubectl", "get", "--raw",
                       f"/api/v1/namespaces/{WORKLOAD_NS}/configmaps?{query}",
                       capture=True, timeout=15)
        overlap = None
        for line in raw.splitlines():
            event = json.loads(line)
            if event["type"] == "ERROR":
                raise RuntimeError(f"Bundle watch failed: {event['object'].get('reason')}")
            obj = event["object"]
            bundle = obj.get("data", {}).get(BUNDLE_KEY, "")
            if anchors(bundle) == expected:
                overlap = bundle
            if obj["metadata"]["resourceVersion"] == end:
                return overlap
        raise RuntimeError("The Bundle watch did not replay through the final revision")


def run_scenario(cluster, workdir):
    old_root = cluster.prepare_rotation()

    def initial_state():
        rotation = cluster.get("pkirotation", ROTATION)
        bundle = cluster.bundle()
        status = (rotation or {}).get("status", {})
        if status.get("phase") == "Idle" and status.get("currentSKID") and bundle:
            if anchors(bundle["data"][BUNDLE_KEY]) == anchors(old_root):
                return bundle

    initial_bundle = wait_for("the baseline rotation and the distributed old root", initial_state)
    old_leaf, old_key = cluster.secret(LEAF, WORKLOAD_NS, "tls.crt", "tls.key")
    cached_client = client_context(initial_bundle["data"][BUNDLE_KEY])
    cached_server = server_context(workdir, old_leaf, old_key)
    check_handshake(cached_client, cached_server, trusted=True)
    print("Baseline: the original workload TLS handshake succeeded", flush=True)

    cluster.renew_root()

    def incoming_root():
        result = cluster.secret(ROOT, TRUST_NS, "tls.crt")
        if result and anchors(result[0]) != anchors(old_root):
            return result[0]

    new_root = wait_for("the replacement root Secret", incoming_root)
    print("The root Secret changed while the client still held the old trust store", flush=True)

    def incoming_leaf():
        result = cluster.secret(LEAF, WORKLOAD_NS, "tls.crt", "tls.key")
        if result and anchors(result[0]) != anchors(old_leaf):
            return result

    new_leaf, new_key = wait_for("the replacement leaf Secret", incoming_leaf)
    reloaded_server = server_context(workdir, new_leaf, new_key)
    check_handshake(client_context(new_root), reloaded_server, trusted=True)
    check_handshake(cached_client, reloaded_server, trusted=False)
    print("The stale client rejected the replacement chain", flush=True)

    def final_state():
        rotation = cluster.get("pkirotation", ROTATION)
        status = (rotation or {}).get("status", {})
        verified = any(condition["type"] == "ChainVerified" and condition["status"] == "True"
                       for condition in status.get("conditions", []))
        bundle = cluster.bundle()
        if status.get("phase") == "Idle" and verified and bundle:
            if anchors(bundle["data"][BUNDLE_KEY]) == anchors(new_root):
                return bundle

    final_bundle = wait_for("completed rotation and a new-root-only target bundle", final_state)
    reloaded_client = client_context(final_bundle["data"][BUNDLE_KEY])
    check_handshake(reloaded_client, cached_server, trusted=False)
    print("The old root was retired while the stale server still presented the old chain", flush=True)
    check_handshake(reloaded_client, reloaded_server, trusted=True)
    print("The handshake succeeded once both TLS contexts reloaded", flush=True)

    overlap = cluster.observe_overlap(
        initial_bundle["metadata"]["resourceVersion"], final_bundle["metadata"]["resourceVersion"],
        anchors(old_root) | anchors(new_root),
    )
    if overlap is None:
        print("The target ConfigMap watch showed no revision with both roots")
    else:
        dual_client = client_context(overlap)
        check_handshake(dual_client, cached_server, trusted=True)
        check_handshake(dual_client, reloaded_server, trusted=True)
        print("The recorded overlap bundle verified both serving chains")


def main():
    missing = [tool for tool in ("go", "docker", "kind", "kubectl", "helm") if not shutil.which(tool)]
    if missing:
        raise SystemExit(f"Required tools missing: {', '.join(missing)}")

    with tempfile.TemporaryDirectory(prefix="pki-delayed-reload-") as directory:
        workdir = Path(directory)
        cluster = Cluster(workdir)
        manager = workdir / "manager"
        cluster.run("go", "build", "-o", str(manager), "./cmd", cwd=OPERATOR, timeout=600)
        try:
            cluster.install()
            with (workdir / "manager.log").open("w+") as log:
                process = subprocess.Popen(
                    [str(manager), "--health-probe-bind-address=0"], env=cluster.env,
                    stdout=log, stderr=subprocess.STDOUT,
                )
                try:
                    run_scenario(cluster, workdir)
                except Exception:
                    log.seek(0)
                    print(log.read(), flush=True)
                    raise
                finally:
                    process.terminate()
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
        finally:
            subprocess.run(["kind", "delete", "cluster", "--name", cluster.name],
                           env=cluster.env, timeout=90, check=False)


if __name__ == "__main__":
    main()

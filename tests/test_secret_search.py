"""Where a secret can be written, how it is found there, and what a report shows of it.

Every value is made up. Strings that look like a live credential are put together at run time, so
that this file itself holds none.
"""

from __future__ import annotations

import base64
import json
import textwrap
import time
from pathlib import Path

import pytest

from configsentry.config import Config
from configsentry.models import ScanResult
from configsentry.output import render
from configsentry.output.report import build_report
from configsentry.scanner import scan

PW = "Zq7!mLp2vB9x"
KEY = "AKIA" + "FIXTUREFIXTURE07"
SK = "FiXtUrEsEcReTkEy" + "0123456789abcdefABCDEF/+"
TOKEN = "ghp_" + "FIXTUREfixtureFIXTUREfixtureFIXTURE0"
PEM = "-----BEGIN " + "RSA PRIVATE KEY-----\n" + "\n".join(["MIIE" + "FIXTURE0" * 7] * 3) + "\nlast+LINE==\n"
PEM += "-----END " + "RSA PRIVATE KEY-----\n"
CERTIFICATE = "-----BEGIN CERTIFICATE-----\nMIID" + "FIXTURE1" * 7 + "\n-----END CERTIFICATE-----\n"

SECRET_RULES = {
    "CS-SEC-001",
    "CS-SEC-002",
    "CS-SEC-003",
    "CS-SEC-004",
    "CS-SEC-005",
    "CS-AWS-080",
    "CS-K8S-020",
    "CS-K8S-033",
    "CS-K8S-035",
}


def run(folder: Path, files: dict[str, str], config: Config | None = None) -> ScanResult:
    for name, text in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    return scan(folder, config or Config(), strict=True)


def places(result: ScanResult) -> list[tuple[str, int]]:
    """`(rule, line)` of every secret that is reported, in the order of the file."""
    found = [f for f in result.findings if f.rule_id in SECRET_RULES]
    return [(f.rule_id, f.location.start_line) for f in sorted(found, key=lambda f: (f.location.start_line, f.rule_id))]


def shown(result: ScanResult) -> str:
    """Everything the five formats say."""
    return "\n".join(render(name, result, Config()) for name in ("table", "json", "sarif", "junit", "html"))


def block(text: str) -> str:
    return textwrap.dedent(text).lstrip("\n")


def script(*lines: str, more: str = "") -> str:
    """An instance whose start script has these lines, from line 3 of the file on."""
    body = "\n".join(lines)
    return f'resource "aws_instance" "web" {{\n  user_data = <<EOF\n{body}\nEOF\n{more}}}\n'


def config_map(**data: str) -> str:
    return json.dumps(
        {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "settings"}, "data": data}, indent=1
    )


# --------------------------------------------------------------------------- partly known values

PARTLY = {
    "a script with one address of another resource": script(
        f"export DB_PASSWORD={PW}", "export DB_HOST=${aws_db_instance.db.address}"
    ),
    "a JSON document with one unknown field": block(
        f"""
        resource "aws_secretsmanager_secret_version" "db" {{
          secret_id     = "prod-db"
          secret_string = jsonencode({{ password = "{PW}", host = aws_db_instance.db.address }})
        }}
        """
    ),
    "a connection string with an unknown host": block(
        f"""
        resource "aws_ssm_parameter" "url" {{
          name  = "url"
          type  = "SecureString"
          value = "postgres://app:{PW}@${{aws_db_instance.db.address}}/app"
        }}
        """
    ),
    "a map merged with an unknown one": block(
        f"""
        variable "extra" {{}}
        resource "aws_lambda_function" "f" {{
          environment {{
            variables = merge(var.extra, {{ DB_PASSWORD = "{PW}" }})
          }}
        }}
        """
    ),
    "a fallback for a variable": block(
        f"""
        variable "pw" {{}}
        resource "aws_db_instance" "db" {{
          password = coalesce(var.pw, "{PW}")
        }}
        """
    ),
    "one branch of an unknown condition": block(
        f"""
        variable "own" {{}}
        resource "aws_db_instance" "db" {{
          password = var.own != "" ? var.own : "{PW}"
        }}
        """
    ),
    "a value handed to a template": block(
        f"""
        resource "aws_instance" "web" {{
          user_data = templatefile("${{path.module}}/start.sh", {{ db_password = "{PW}" }})
        }}
        """
    ),
}


@pytest.mark.parametrize("name", PARTLY)
def test_a_secret_in_a_partly_known_value_is_found(name: str, tmp_path: Path) -> None:
    result = run(tmp_path, {"main.tf": PARTLY[name]})
    line = next(n for n, text in enumerate(PARTLY[name].split("\n"), start=1) if PW in text)
    assert [(place[1]) for place in places(result)] == [line]
    assert PW not in shown(result)


def test_what_is_not_known_is_not_called_a_secret(tmp_path: Path) -> None:
    text = block(
        """
        variable "pw" {}
        variable "stage" {}
        resource "aws_db_instance" "db" {
          password = "prefix-${var.pw}"
        }
        resource "aws_db_instance" "other" {
          password = lookup(var.passwords, "production-database-7")
        }
        resource "aws_db_instance" "file" {
          password = trimspace(file("${path.module}/secrets/db-password-2.txt"))
        }
        """
    )
    assert places(run(tmp_path, {"main.tf": text})) == []


# --------------------------------------------------------------------------- inside a line

LINES = {
    "at the start": f"DB_PASSWORD={PW}",
    "exported": f"export DB_PASSWORD={PW}",
    "after another command": f"cd /app; export DB_PASSWORD={PW}",
    "before a command": f"DB_PASSWORD={PW} ./migrate.sh",
    "an option of docker": f"docker run -e DB_PASSWORD={PW} --name app registry.internal/app:1",
    "a long option": f"psql --username=app --password={PW} --host=db",
    "a long option and a blank": f"app --db-password {PW} --verbose",
    "written to a file": f'echo "DB_PASSWORD={PW}" >> /etc/app.env',
    "written with single quotes": f"echo 'DB_PASSWORD={PW}' >> /etc/app.env",
    "a systemd unit": f"Environment=DB_PASSWORD={PW}",
    "a quoted systemd unit": f'Environment="DB_PASSWORD={PW}"',
    "PowerShell": f'$env:DB_PASSWORD = "{PW}"',
    "Windows": f"setx DB_PASSWORD {PW}",
    "Python": f'os.environ["DB_PASSWORD"] = "{PW}"',
    "typed Python": f'password: str = "{PW}"',
    "a default in Python": f'os.environ.get("DB_PASSWORD", "{PW}")',
    "Go and Pascal": f'password := "{PW}"',
    "Ruby": f'password => "{PW}"',
    "JSON": f'{{"host": "db", "password": "{PW}"}}',
    "JSON in a string": f'curl -d "{{\\"password\\": \\"{PW}\\"}}" https://api.internal/login',
    "YAML in one line": f"db: {{user: app, password: {PW}}}",
    "XML": f"<server><username>app</username><password>{PW}</password></server>",
    "an XML attribute": f'<add key="DbPassword" value="{PW}" />',
    "a Java option": f"java -Dspring.datasource.password={PW} -jar app.jar",
    "a connection string": f"jdbc:postgresql://db/app?user=app&password={PW}&ssl=true",
    "ADO.NET": f'"Server=db;Database=app;User Id=app;Password={PW};"',
    "a comment": f"# DB_PASSWORD={PW}",
    "a call with keywords": f'connect(host=db, password="{PW}", port=5432)',
    "a weak password in a script": "export DB_PASSWORD=super_duper_pw",
    "a semicolon in a settings file": "DB_PASSWORD=Zq7;!mLp2vB9x",
}


@pytest.mark.parametrize("name", LINES)
def test_an_assignment_is_found_wherever_it_stands_in_a_line(name: str, tmp_path: Path) -> None:
    result = run(tmp_path, {"main.tf": script("#!/bin/bash", "set -e", LINES[name], "exec app")})
    assert places(result) == [("CS-SEC-004", 5)]
    assert not [value for value in (PW, "super_duper_pw", "mLp2vB9x") if value in shown(result)]


@pytest.mark.parametrize("name", LINES)
def test_an_assignment_is_found_in_a_text_of_one_line(name: str, tmp_path: Path) -> None:
    result = run(tmp_path, {"app.json": config_map(settings=LINES[name])})
    assert [rule for rule, _ in places(result)] == ["CS-K8S-033"]
    assert PW not in shown(result)


AWS_LINES = {
    "aws configure": f"aws configure set aws_secret_access_key {SK}",
    "before a command": f"AWS_SECRET_ACCESS_KEY={SK} aws s3 ls",
    "camel case": f'{{"secretAccessKey": "{SK}"}}',
    "an option": f"tool --secret-key {SK}",
}


@pytest.mark.parametrize("name", AWS_LINES)
def test_an_aws_secret_key_is_found_wherever_it_stands_in_a_line(name: str, tmp_path: Path) -> None:
    result = run(tmp_path, {"main.tf": script("#!/bin/bash", AWS_LINES[name], "exec app")})
    assert places(result) == [("CS-SEC-002", 4)]
    assert SK not in shown(result)


URLS = {
    "in a script": f"export DATABASE_URL=postgres://app:{PW}@db/app",
    "in JSON": f'{{"url": "postgres://app:{PW}@db/app"}}',
    "an option": f"app --url=postgres://app:{PW}@db:5432/app",
    "without a user": f"redis://:{PW}@cache:6379",
    "jdbc": f"jdbc:mysql://app:{PW}@db/app",
    "in a sentence": f"connect with amqp://app:{PW}@mq/vhost, then wait",
}


@pytest.mark.parametrize("name", URLS)
def test_a_password_in_a_url_is_found_anywhere(name: str, tmp_path: Path) -> None:
    result = run(tmp_path, {"app.json": config_map(one=URLS[name], many=f"first: 1\n{URLS[name]}\nlast: 2\n")})
    assert [rule for rule, _ in places(result)] == ["CS-K8S-033"] * 2
    assert PW not in shown(result)


def test_provisioners_and_arguments_are_searched(tmp_path: Path) -> None:
    terraform = block(
        f"""
        resource "null_resource" "setup" {{
          provisioner "remote-exec" {{
            inline = ["export DB_PASSWORD={PW}", "./setup.sh"]
          }}
          provisioner "local-exec" {{
            command = "AWS_SECRET_ACCESS_KEY={SK} aws s3 ls"
          }}
        }}
        """
    )
    pod = block(
        f"""
        apiVersion: v1
        kind: Pod
        metadata:
          name: app
        spec:
          containers:
            - name: a
              image: registry.internal/app:1
              args: ["--db-password={PW}"]
            - name: b
              image: registry.internal/app:1
              args: ["--db-password", "{PW}"]
            - name: c
              image: registry.internal/app:1
              command: ["sh", "-c", "export DB_PASSWORD={PW}; exec app"]
        """
    )
    assert places(run(tmp_path / "tf", {"main.tf": terraform})) == [("CS-SEC-004", 3), ("CS-SEC-002", 6)]
    assert places(run(tmp_path / "k8s", {"pod.yaml": pod})) == [("CS-SEC-004", n) for n in (9, 12, 15)]


# --------------------------------------------------------------------------- structures


def test_json_and_name_value_pairs_are_read_as_what_they_are(tmp_path: Path) -> None:
    text = block(
        f"""
        resource "aws_ecs_task_definition" "app" {{
          family = "app"
          container_definitions = jsonencode([{{
            name  = "app"
            image = "app:1"
            environment = [
              {{ name = "DB_PASSWORD", value = "{PW}" }},
              {{ name = "LOG_LEVEL", value = "information" }},
            ]
            secrets = [{{ name = "API_TOKEN", valueFrom = "arn:aws:ssm:eu-west-1:111122223333:parameter/token" }}]
          }}])
        }}
        resource "aws_codebuild_project" "app" {{
          name = "app"
          environment {{
            environment_variable {{
              name  = "NPM_TOKEN"
              value = "x7Kq9vR2pLm4"
            }}
          }}
        }}
        resource "aws_elastic_beanstalk_environment" "app" {{
          setting {{
            namespace = "aws:elasticbeanstalk:application:environment"
            name      = "DB_PASSWORD"
            value     = "b3Tz8wQn5Yc1"
          }}
        }}
        """
    )
    result = run(tmp_path, {"main.tf": text})
    assert places(result) == [("CS-SEC-004", 7), ("CS-SEC-004", 18), ("CS-SEC-004", 26)]
    for value in (PW, "x7Kq9vR2pLm4", "b3Tz8wQn5Yc1"):
        assert value not in shown(result)


def test_maps_of_passwords_and_values_of_secret_kinds(tmp_path: Path) -> None:
    text = block(
        f"""
        variable "db_password" {{
          type = map(string)
          default = {{
            prod = "{PW}"
            dev  = "b3Tz8wQn5Yc1"
          }}
        }}
        resource "aws_ssm_parameter" "pw" {{
          name  = "/app/pw"
          type  = "SecureString"
          value = "x7Kq9vR2pLm4"
        }}
        resource "aws_ssm_parameter" "plain" {{
          name  = "/app/stage"
          type  = "String"
          value = "production-7"
        }}
        resource "aws_db_instance" "db" {{
          password_wo         = "n5Wd1sXc8Ke3"
          password_wo_version = 1
        }}
        resource "aws_elasticache_user" "app" {{
          passwords = ["h6Jf2gMz9Pt4rAq7"]
        }}
        """
    )
    result = run(tmp_path, {"main.tf": text})
    assert places(result) == [("CS-SEC-004", line) for line in (4, 5, 11, 19, 23)]


@pytest.mark.parametrize(
    "kind",
    [
        "Rollout",
        "Service",
        "DeploymentConfig",
        "PodTemplate",
        "Function",
    ],
)
def test_environment_variables_of_other_kinds_are_searched(kind: str, tmp_path: Path) -> None:
    text = block(
        f"""
        apiVersion: example.internal/v1
        kind: {kind}
        metadata:
          name: app
        spec:
          template:
            spec:
              containers:
                - name: app
                  image: registry.internal/app:1
                  env:
                    - name: DB_PASSWORD
                      value: {PW}
                    - name: LOG_LEVEL
                      value: information
                    - name: GIT
                      value: {TOKEN}
        """
    )
    result = run(tmp_path, {"app.yaml": text})
    assert places(result) == [("CS-SEC-004", 13), ("CS-SEC-005", 17)]


# --------------------------------------------------------------------------- base64


def test_base64_is_decoded(tmp_path: Path) -> None:
    plain = f"#!/bin/bash\nexport DB_PASSWORD={PW}\nexec app\n"
    encoded = base64.b64encode(plain.encode()).decode()
    text = block(
        f"""
        resource "aws_launch_template" "a" {{
          user_data = base64encode(<<-EOF
            #!/bin/bash
            export DB_PASSWORD={PW}
          EOF
          )
        }}
        resource "aws_instance" "b" {{
          user_data_base64 = "{encoded}"
        }}
        """
    )
    result = run(tmp_path, {"main.tf": text})
    assert places(result) == [("CS-SEC-004", 4), ("CS-SEC-004", 9)]
    assert PW not in shown(result)
    assert encoded not in shown(result)


def test_binary_data_of_a_config_map_is_decoded(tmp_path: Path) -> None:
    document = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": "tls"},
        "binaryData": {"server.key": base64.b64encode(PEM.encode()).decode()},
    }
    assert [rule for rule, _ in places(run(tmp_path, {"cm.json": json.dumps(document, indent=1)}))] == ["CS-K8S-033"]


def test_wrapped_base64_in_a_secret_is_decoded(tmp_path: Path) -> None:
    encoded = base64.b64encode(PEM.encode()).decode()
    wrapped = "\n".join("    " + encoded[i : i + 76] for i in range(0, len(encoded), 76))
    text = "apiVersion: v1\nkind: Secret\nmetadata:\n  name: tls\ntype: Opaque\ndata:\n  tls.key: |\n" + wrapped + "\n"
    text += (
        "---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: app\nspec:\n  containers:\n    - {name: app, image: app}\n"
    )
    result = run(tmp_path, {"app.yaml": text})
    assert "CS-SEC-003" in {rule for rule, _ in places(result)}
    everything = shown(result)
    assert not [line for line in wrapped.split() if line[4:] in everything]


# --------------------------------------------------------------------------- Secret manifests


def secret(**values: str) -> str:
    return json.dumps(
        {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "app"}, "stringData": values}, indent=1
    )


FILES_IN_SECRETS = {
    "a variable on another line": f"password: {PW}\nlevel: ${{LOG_LEVEL}}\n",
    "an example address": f"url=https://api.example.com/\npassword={PW}\n",
    "a template on another line": f"host: {{{{ .Values.host }}}}\npassword: {PW}\n",
    "Maven settings": f"<settings>\n<server><id>your-server</id>\n<password>{PW}</password></server>\n</settings>",
    "a registry login": '{"auths":{"registry.example.com":{"auth":"'
    + base64.b64encode(f"app:{PW}".encode()).decode()
    + '"}}}',
}


@pytest.mark.parametrize("name", FILES_IN_SECRETS)
def test_a_placeholder_elsewhere_in_a_file_does_not_hide_its_secret(name: str, tmp_path: Path) -> None:
    result = run(tmp_path, {"secret.json": secret(file=FILES_IN_SECRETS[name])})
    assert [rule for rule, _ in places(result)] == ["CS-K8S-035"]
    assert PW not in shown(result)


@pytest.mark.parametrize(
    ("file", "rules"),
    [
        (f"aws_access_key_id: {KEY}\npassword: {PW}\n", ["CS-SEC-001", "CS-K8S-035"]),
        (f"{KEY}", ["CS-SEC-001"]),
        (f"  {TOKEN}\n", ["CS-SEC-005"]),
    ],
    ids=["a key and a password", "only a key", "only a token"],
)
def test_a_file_with_a_known_secret_and_another_one_names_both(tmp_path: Path, file: str, rules: list[str]) -> None:
    """A value that is nothing but a credential of a known format keeps that rule alone (D-055)."""
    result = run(tmp_path, {"secret.json": secret(file=file)})
    assert sorted(rule for rule, _ in places(result)) == sorted(rules)
    assert PW not in shown(result) and KEY not in shown(result)


NOT_SECRET = {
    "a certificate": CERTIFICATE,
    "two certificates": CERTIFICATE * 2,
    "a public key": "-----BEGIN PUBLIC KEY-----\nMIIB" + "FIXTURE2" * 7 + "\n-----END PUBLIC KEY-----\n",
    "a public SSH key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFIXTUREFIXTUREFIXTUREFIXTUREFIXTUREFIX deploy@internal",
    "a path for a plugin": "<path:secret/data/db#password>",
    "an encrypted value": "ENC[AES256_GCM,data:Zml4dHVyZQ==,iv:Zml4dHVyZQ==,tag:Zml4dHVyZQ==,type:str]",
    "a file of placeholders": "password: ${DB_PASSWORD}\nlevel: ${LOG_LEVEL}\n",
}


@pytest.mark.parametrize("name", NOT_SECRET)
def test_public_and_encrypted_values_of_a_secret_are_not_reported(name: str, tmp_path: Path) -> None:
    assert places(run(tmp_path, {"secret.json": secret(value=NOT_SECRET[name])})) == []


# --------------------------------------------------------------------------- names

HOLD_A_SECRET = [
    "dbPassword",
    "adminPassword",
    "accessToken",
    "authToken",
    "jwtSecret",
    "PGPASSWORD",
    "passphrase",
    "DB_PASSWORD_PROD",
    "password1",
    "SECRET_KEY_BASE",
    "MYSQL_PWD",
    "OAuthToken",
    "rootpassword",
    "clientSecret",
    "apiKey",
    "APIKey",
    "tunnel1_preshared_key",
    "password_wo",
    "storepass",
    "spring.datasource.password",
    "github_token_2",
    "encryptionKey",
    "secret_binary",
    "passwords",
]
HOLD_NONE = [
    "passwordLength",
    "passwordPolicy",
    "secretName",
    "secretArn",
    "tokenTtl",
    "tokenType",
    "accessKeyId",
    "kmsKeyId",
    "sortKey",
    "bypass",
    "compass",
    "tokenizer",
    "maxTokens",
    "http_tokens",
    "token_validity_units",
    "password_wo_version",
    "proxy_pass",
    "fastcgi_pass",
    "secret_id",
    "manage_master_user_password_rotation",
    "passwordSecretRef",
    "author",
    "authority",
    "keyboard",
]


@pytest.mark.parametrize("name", HOLD_A_SECRET)
def test_a_name_that_holds_a_secret(name: str, tmp_path: Path) -> None:
    result = run(tmp_path, {"app.json": config_map(**{name: PW})})
    assert [rule for rule, _ in places(result)] == ["CS-K8S-033"]


@pytest.mark.parametrize("name", HOLD_NONE)
def test_a_name_that_holds_no_secret(name: str, tmp_path: Path) -> None:
    assert places(run(tmp_path, {"app.json": config_map(**{name: PW})})) == []


# --------------------------------------------------------------------------- references and placeholders

REFERENCES = [
    "export DB_PASSWORD=$PASSWORD",
    'export DB_PASSWORD="$POSTGRES_PASSWORD"',
    "MYSQL_PWD=$MYSQL_ROOT_PASSWORD mysql",
    "DB_PASSWORD=$1",
    'password = os.environ["DB_PASSWORD"]',
    'password = os.getenv("DB_PASSWORD")',
    'password = get_secret("prod/db-7")',
    "password = config.password",
    "password=password, user=user)",
    "set DB_PASSWORD=%DB_PASSWORD%",
    "DB_PASSWORD=@TOKEN@",
    "password: $PG_PASSWORD",
    "password: $__file{/etc/secrets/pw}",
    "password: !vault prod/db-7",
    'DB_PASSWORD="$(aws ssm get-parameter --name /db/pw-7)"',
    "DB_PASSWORD=`cat /run/secrets/pw`",
    "docker login --password-stdin registry.internal",
    "app --password --verbose-7",
    "docker build --secret id=npmrc,src=/root/.npmrc .",
    "password = var.db_password",
    'if [ "$PASSWORD" == "something-else-7" ]; then',
    "the password: must be at least 8 characters long",
    "password: required, at least 12 characters",
    "DB_SECRET_ARN=arn:aws:secretsmanager:eu-west-1:111122223333:secret:app-AbCdEf",
    "docker pull registry.internal/auth-token:1.4.2-alpine3",
    "image: external-secret:v0.9.1b7",
    "self.last_token = last_token",
    "    token=token,",
    "names = ['NSURLCredential', 'NSURLCredentialStorage', 'NSURLSession']",
    "give the --username and --password options instead of a file",
    "CREDENTIAL = 'credential'",
    "token = TOKEN_BLOCK_BEGIN",
    "prev_token = (token_type, token_string, position)",
    "def feed(self, token: TextOrSlice, newline=True):",
    "def parse(self, state, last_token: Optional[Token]=None):",
    "def add(self, token: tokenize.TokenInfo) -> None:",
    "hold(token=hold.participant.token, reason=reason, error=error)",
    "login(password=user_password, retries=3)",
    'lines.append(f"token={record.token}")',
    'print(f"password={password!r}")',
    "raise ValueError(f'Unexpected token: {self.tokens[self.pos].value!r}')",
    'raise ValueError("Unknown token: %(tok)r" % locals())',
    'logger.info("password: %s", password)',
    'ERRORS = {TOKEN: "Unknown token", PASSWORD: "Please enter a new password"}',
    "password: '{{resolve:secretsmanager:MySecret-7:SecretString:password-7}}'",
    "password: env:DB_PASSWORD_7",
    'password: "#{DB_PASSWORD_7}#"',
]


@pytest.mark.parametrize("line", REFERENCES)
def test_a_reference_in_a_script_is_not_a_secret(line: str, tmp_path: Path) -> None:
    assert places(run(tmp_path, {"app.json": config_map(script=f"#!/bin/sh\n{line}\nexec app\n")})) == []


PLACEHOLDERS = [
    "~/.ssh/id_rsa",
    "./keys/deploy_key",
    "changeit",
    "[redacted]",
    "insert-password-here",
    "my-password",
    "POSTGRES_PASSWORD",
    "minutes",
    "AKIA" + "I44QH8DHBEXAMPLE",
    "je7MtGbClwBF/2Zp9Utk/h3yCo8nvb" + "EXAMPLEKEY",
]


@pytest.mark.parametrize("value", PLACEHOLDERS)
def test_a_value_that_stands_in_for_a_secret_is_not_reported(value: str, tmp_path: Path) -> None:
    text = f'resource "aws_db_instance" "db" {{\n  password = "{value}"\n  secret_key = "{value}"\n}}\n'
    assert places(run(tmp_path, {"main.tf": text})) == []


STORES = {
    "a sealed secret": """
        apiVersion: bitnami.com/v1alpha1
        kind: SealedSecret
        metadata:
          name: db
        spec:
          encryptedData:
            password: AgBy3i4OJSWK9PiTySYZZA9rO43cGDEq2fixture7
        """,
    "an external secret": """
        apiVersion: external-secrets.io/v1beta1
        kind: ExternalSecret
        metadata:
          name: db
        spec:
          target:
            name: db
          data:
            - secretKey: POSTGRES_PASSWORD
              remoteRef:
                key: prod/db-7
                property: password
            - secretKey: token7
              remoteRef:
                key: prod/token-7
        """,
    "names in Ingress annotations": """
        apiVersion: networking.k8s.io/v1
        kind: Ingress
        metadata:
          name: web
          annotations:
            nginx.ingress.kubernetes.io/auth-secret: basic-auth
            nginx.ingress.kubernetes.io/auth-tls-secret: default/client-ca-2
        spec:
          tls:
            - hosts: [app.internal]
        """,
    "a middleware": """
        apiVersion: traefik.io/v1alpha1
        kind: Middleware
        metadata:
          name: auth
          labels:
            token: session-store-7
        spec:
          basicAuth:
            secret: admin-users-auth
        """,
    "a vault agent": """
        apiVersion: v1
        kind: Pod
        metadata:
          name: app
          annotations:
            vault.hashicorp.com/agent-inject-secret-db-password: internal/data/database/config7
        spec:
          containers:
            - name: app
              image: registry.internal/app:1
        """,
    "a user of a message broker": """
        apiVersion: kafka.strimzi.io/v1beta2
        kind: KafkaConnect
        metadata:
          name: connect
        spec:
          authentication:
            type: scram-sha-512
            passwordSecret:
              secretName: connect-user-2
              password: user.password
          tls:
            passwordSecret: {secretName: connect-user-3, password: login-value}
        """,
    "a driver that mounts secrets": """
        apiVersion: secrets-store.csi.x-k8s.io/v1
        kind: SecretProviderClass
        metadata:
          name: db
        spec:
          provider: vault
          parameters:
            objects: |
              - objectName: db
                secretPath: secret/data/db
                secretKey: "db-login-prod7"
        """,
}


@pytest.mark.parametrize("name", STORES)
def test_the_name_of_a_secret_is_not_a_secret(name: str, tmp_path: Path) -> None:
    assert places(run(tmp_path, {"app.yaml": block(STORES[name])})) == []


def test_a_literal_in_a_custom_resource_is_still_found(tmp_path: Path) -> None:
    text = block(
        f"""
        apiVersion: example.internal/v1
        kind: Database
        metadata:
          name: db
        spec:
          adminPassword: {PW}
          oauth:
            clientSecret: 9f86d081884c7d659a2feaa0c55ad015
          secret: hunter22
        """
    )
    assert places(run(tmp_path, {"app.yaml": text})) == [("CS-SEC-004", line) for line in (6, 8, 9)]


def test_a_password_next_to_the_name_of_a_secret_is_still_found(tmp_path: Path) -> None:
    text = "apiVersion: example.internal/v1\nkind: Database\nmetadata: {name: db}\nspec:\n"
    text += f"  login: {{secretName: db-user, password: {PW}}}\n  other: {{secretName: db-user, password: hunter22}}\n"
    assert places(run(tmp_path, {"app.yaml": text})) == [("CS-SEC-004", 5), ("CS-SEC-004", 6)]


def test_the_path_of_a_secret_is_not_a_secret(tmp_path: Path) -> None:
    text = block(
        """
        output "db_secret" {
          value = "prod/db/main"
        }
        resource "aws_db_instance" "db" {
          tags = { secret = "teams/shop/db" }
        }
        output "client_secret" {
          value = "prod/db/main7"
        }
        output "login_secret" {
          value = "correct-horse-battery"
        }
        """
    )
    assert places(run(tmp_path, {"main.tf": text})) == [("CS-SEC-004", 8), ("CS-SEC-004", 11)]


POSSIBLE = {
    "coalesce": 'coalesce(var.pw, "correcthorse")',
    "coalesce with more unknown values": 'coalesce(var.pw, var.other, "", "correcthorse")',
    "coalesce behind an attribute": 'coalesce(aws_db_instance.other.address, "correcthorse")',
    "lookup": 'lookup(var.logins, "db", "correcthorse")',
    "a condition": 'var.pw != "" ? var.pw : "correcthorse"',
}


@pytest.mark.parametrize("name", POSSIBLE)
def test_a_password_that_is_used_when_nothing_else_is_given_is_found(name: str, tmp_path: Path) -> None:
    text = 'variable "pw" {}\nvariable "other" {}\nvariable "logins" {}\nresource "aws_db_instance" "other" {}\n'
    text += f'resource "aws_db_instance" "db" {{\n  password = {POSSIBLE[name]}\n}}\n'
    assert places(run(tmp_path, {"main.tf": text})) == [("CS-SEC-004", 6)]


def test_an_argument_that_is_never_used_is_only_a_guess(tmp_path: Path) -> None:
    text = 'variable "pw" {}\nresource "aws_db_instance" "db" {\n  password = replace(var.pw, "correcthorse", "")\n}\n'
    assert places(run(tmp_path, {"main.tf": text})) == []


def test_a_list_of_actions_is_not_a_name_and_its_value(tmp_path: Path) -> None:
    actions = '["iam:ChangePassword", "sts:GetSessionToken", "kms:GenerateDataKey7"]'
    text = (
        f'resource "aws_iam_policy" "p" {{\n  policy = jsonencode({{ Statement = [{{ Action = {actions} }}] }})\n}}\n'
    )
    text += script(f"python -c 'allow({actions})'", 'policy=\'{"Action": ' + actions + "}'")
    assert places(run(tmp_path, {"main.tf": text})) == []


def test_a_finding_says_where_in_the_value_the_secret_stands(tmp_path: Path) -> None:
    text = script(f"export DB_PASSWORD={PW}", f"echo {KEY}", f"curl https://app:{PW}x@api.internal/")
    text += f'resource "aws_ssm_parameter" "p" {{\n  type = "SecureString"\n  value = "{PW}y"\n}}\n'
    text += 'resource "aws_ecs_task_definition" "t" {\n'
    text += f'  container_definitions = jsonencode([{{ token = "{PW}z" }}])\n}}\n'
    result = run(tmp_path, {"main.tf": text})
    found = sorted((f.location.start_line, f.message, f.evidence) for f in result.findings if f.rule_id in SECRET_RULES)
    assert [(message, evidence) for _, message, evidence in found] == [
        (
            "aws_instance.web: hard-coded secret in `user_data` (DB_PASSWORD)",
            "user_data: DB_PASSWORD = Zq7!********",
        ),
        ("aws_instance.web: AWS access key ID in `user_data`", "user_data = AKIA********"),
        ("aws_instance.web: password inside a URL in `user_data`", "user_data = Zq7!********"),
        ("aws_ssm_parameter.p: hard-coded secret in `value`", "value = Zq7!********"),
        (
            "aws_ecs_task_definition.t: hard-coded secret in `container_definitions[0].token`",
            "container_definitions[0].token = Zq7!********",
        ),
    ]


# --------------------------------------------------------------------------- one secret, one finding, one line


def test_a_secret_is_reported_once_where_it_is_written(tmp_path: Path) -> None:
    text = block(
        f"""
        variable "db_password" {{
          default = "{PW}"
        }}
        locals {{
          token  = "x7Kq9vR2pLm4"
          plain  = "b3Tz8wQn5Yc1"
        }}
        resource "aws_db_instance" "a" {{
          password = var.db_password
        }}
        resource "aws_db_instance" "b" {{
          password = local.token
        }}
        resource "aws_lambda_function" "c" {{
          environment {{
            variables = {{ DB_PASSWORD = var.db_password, TOKEN = local.token }}
          }}
        }}
        resource "aws_db_instance" "d" {{
          password = local.plain
        }}
        module "db" {{
          source   = "./db"
          password = "n5Wd1sXc8Ke3"
        }}
        output "db_password" {{
          value = var.db_password
        }}
        """
    )
    module = block(
        """
        variable "password" {}
        resource "aws_db_instance" "this" {
          password = var.password
        }
        """
    )
    result = run(tmp_path, {"main.tf": text, "db/main.tf": module})
    # `local.plain` has a name that says nothing: only its use shows what it is
    assert places(result) == [("CS-SEC-004", line) for line in (2, 5, 20, 24)]
    assert {f.location.file for f in result.findings if f.rule_id == "CS-SEC-004"} == {"main.tf"}


def test_the_same_password_in_two_places_is_two_findings(tmp_path: Path) -> None:
    lines = [f"export A_PASSWORD={PW}", f"export B_PASSWORD={PW}"]
    result = run(tmp_path, {"main.tf": script(*lines)})
    assert places(result) == [("CS-SEC-004", 3), ("CS-SEC-004", 4)]
    accepted = 'configsentry:ignore CS-SEC-004 reason="test account"'
    result = run(tmp_path, {"main.tf": script(f"{lines[0]} # {accepted}", lines[1])})
    states = sorted((f.location.start_line, f.suppressed) for f in result.findings if f.rule_id == "CS-SEC-004")
    assert states == [(3, True), (4, False)]


def test_a_secret_is_reported_at_its_own_line_and_not_at_a_comment(tmp_path: Path) -> None:
    text = block(
        f"""
        apiVersion: v1
        kind: ConfigMap
        metadata:
          name: app
        data:
          app.ini: |
            ; {PW} was rotated
            user=app
            password={PW}
        """
    )
    assert places(run(tmp_path, {"cm.yaml": text})) == [("CS-K8S-033", 9)]


def test_values_for_variables_are_searched(tmp_path: Path) -> None:
    files = {
        "main.tf": 'variable "db_password" {}\nvariable "region" {}\noutput "region" {\n  value = var.region\n}\n',
        "terraform.tfvars": f'region = "eu-west-1"\ndb_password = "{PW}"\n',
        "extra.auto.tfvars.json": json.dumps({"api_token": "x7Kq9vR2pLm4"}, indent=1),
        "prod.tfvars": 'admin_password = "b3Tz8wQn5Yc1"\n',
    }
    result = run(tmp_path, files)
    found = sorted((f.location.file, f.location.start_line) for f in result.findings if f.rule_id == "CS-SEC-004")
    assert found == [("extra.auto.tfvars.json", 2), ("prod.tfvars", 1), ("terraform.tfvars", 2)]
    accepted = f'db_password = "{PW}" # configsentry:ignore CS-SEC-004 reason="test account"\n'
    result = run(tmp_path, {**files, "terraform.tfvars": accepted})
    assert [f.location.file for f in result.findings if f.suppressed] == ["terraform.tfvars"]


def test_a_folder_that_holds_only_values_is_searched(tmp_path: Path) -> None:
    files = {"environments/prod.tfvars": f'db_password = "{PW}"\n', "environments/dev.tfvars": 'region = "eu-west-1"\n'}
    result = run(tmp_path, files)
    assert [(f.rule_id, f.location.file) for f in result.findings] == [("CS-SEC-004", "environments/prod.tfvars")]
    assert result.stats["files"] == 2


@pytest.mark.parametrize("name", ["prod.tfvars", "prod.auto.tfvars.json"])
def test_a_file_of_values_can_be_scanned_alone(name: str, tmp_path: Path) -> None:
    text = f'db_password = "{PW}"\n' if name.endswith(".tfvars") else json.dumps({"db_password": PW})
    (tmp_path / name).write_text(text, encoding="utf-8")
    result = scan(tmp_path / name, Config(), strict=True)
    assert [(f.rule_id, f.location.file, f.location.start_line) for f in result.findings] == [("CS-SEC-004", name, 1)]


@pytest.mark.parametrize(
    ("name", "text"),
    [("broken.auto.tfvars.json", '{"db_password": '), ("broken.tfvars", 'db_password = = "x"\n')],
)
def test_a_broken_file_of_values_is_named_once(name: str, text: str, tmp_path: Path) -> None:
    result = run(tmp_path, {name: text, "main.tf": 'variable "db_password" {}\n'})
    assert [(n.kind, n.file) for n in result.notices] == [("parse_error", name)]


def test_files_of_values_are_found_by_workers_too(tmp_path: Path) -> None:
    folders = {f"env{number}/prod.tfvars": f'db_password = "{PW}{number}"\n' for number in range(40)}
    alone = run(tmp_path, folders)
    together = scan(tmp_path, Config(), jobs=2, strict=True)
    assert len(alone.findings) == 40
    assert [f.fingerprint for f in together.findings] == [f.fingerprint for f in alone.findings]


def test_the_name_of_a_resource_in_an_output_is_not_a_secret(tmp_path: Path) -> None:
    text = block(
        """
        resource "aws_secretsmanager_secret" "s" {
          name = "myapp-prod-7"
        }
        output "secret" {
          value = aws_secretsmanager_secret.s.name
        }
        """
    )
    assert places(run(tmp_path, {"main.tf": text})) == []


# --------------------------------------------------------------------------- keys without a last line

BODY_LINE = "MIIE" + "FIXTURE0" * 7
HEADER = "-----BEGIN " + "RSA PRIVATE KEY-----"
UNFINISHED = {
    "a plain key": [HEADER, BODY_LINE, BODY_LINE, "last+LINE=="],
    "an encrypted key": [HEADER, "Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-128-CBC,0011FFAA", "", BODY_LINE, BODY_LINE],
    "a key in one line": [f'KEY="{HEADER}\\n{BODY_LINE}\\n{BODY_LINE}\\nlast7LINE"'],
    "only the first line": [HEADER],
}


@pytest.mark.parametrize("name", UNFINISHED)
def test_a_key_without_its_last_line_hides_only_itself(name: str, tmp_path: Path) -> None:
    key = UNFINISHED[name]
    text = script("cat > key.pem <<KEY", *key, "KEY", "echo the next line", f"export DB_PASSWORD={PW}", "echo done")
    result = run(tmp_path, {"main.tf": text})
    assert places(result) == [("CS-SEC-003", 4), ("CS-SEC-004", 6 + len(key))]
    lines = {
        row["line"]: row["text"]
        for f in build_report(result, Config(), excerpts=True)["findings"]
        for row in f["excerpt"]
    }
    assert lines[5 + len(key)] == "echo the next line"
    assert lines[7 + len(key)] == "echo done"
    assert not [part for part in ("FIXTURE0", "last+LINE", "last7LINE") if part in shown(result)]


def test_a_finished_key_behind_an_unfinished_one(tmp_path: Path) -> None:
    text = script(HEADER, BODY_LINE, "echo between", *PEM.strip().split("\n"), "echo behind")
    result = run(tmp_path, {"main.tf": text})
    report = build_report(result, Config(), excerpts=True)
    excerpts = [row["text"] for f in report["findings"] for row in f["excerpt"]]
    assert "echo between" in excerpts
    assert "FIXTURE0" not in shown(result)


@pytest.mark.parametrize("form", ["data:\n  tls.key: >-\n", "data:\n  tls.key:\n", "data:\n  tls.key: |\n"])
def test_a_wrapped_key_is_hidden_however_yaml_joins_its_lines(form: str, tmp_path: Path) -> None:
    pieces = textwrap.wrap(base64.b64encode(PEM.encode()).decode(), 40)
    text = "apiVersion: v1\nkind: Secret\nmetadata: {name: tls}\n" + form + "".join(f"    {p}\n" for p in pieces)
    result = run(tmp_path, {"app.yaml": text})
    assert [rule for rule, _ in places(result)] == ["CS-SEC-003"]
    assert not [piece for piece in pieces if piece in shown(result)]


# --------------------------------------------------------------------------- long texts


def test_the_first_200000_characters_of_a_long_text_are_searched(tmp_path: Path) -> None:
    text = f"password={PW}\n" + "x = 1\n" * 40_000
    assert [rule for rule, _ in places(run(tmp_path, {"app.json": config_map(ini=text)}))] == ["CS-K8S-033"]


@pytest.mark.parametrize(
    "piece",
    [
        *(
            "eyJ-",
            "eyJa.eyJ",
            "password",
            "password=",
            "x://a:",
            "a:b@",
            '"password":"',
            "$A",
            "-----BEGIN A ",
            "a.b/c-",
        ),
        *(HEADER, HEADER + "\n", HEADER + "\n" + "A" * 20 + "\n"),
    ],
)
def test_a_long_text_made_to_be_slow_is_searched_in_time(piece: str, tmp_path: Path) -> None:
    text = (piece * (200_000 // len(piece) + 1))[:200_000]
    started = time.perf_counter()
    run(tmp_path, {"app.json": config_map(a=text, b=text + "!", c="{" + text)})
    assert time.perf_counter() - started < 10


# --------------------------------------------------------------------------- what a report shows

SPELLINGS = {
    "a JSON document": (
        "main.tf",
        'resource "aws_secretsmanager_secret_version" "v" {\n'
        f'  secret_string = jsonencode({{ password = "{PW}" }})\n}}\n',
        [PW],
    ),
    "a number sign inside quotes": (
        "main.tf",
        script('export DB_PASSWORD="Zq7mLp2v#TAILwx9k"', 'export OTHER="with a blank" DB_PASS="Kq2 tail9TAIL"'),
        ["#TAIL", "tail9TAIL"],
    ),
    "a number sign without quotes": ("main.tf", script("db.password=Xk#29Summer-2027"), ["29Summer", "2027"]),
    "a YAML quote": ("app.yaml", "it''s-Zq7mLp2vB", ["s-Zq7mLp2vB"]),
    "a YAML escape": ("app.yaml", '"Zq7mLp\\x32vB9xTAIL"', ["vB9xTAIL"]),
    "an escape as Go writes it": ("app.yaml", '"Zq7mLp\\u0026vB9xTAIL"', ["vB9xTAIL"]),
    "a folded text": ("app.yaml", ">-\n    Zq7mLp2vB9x\n    second9TAIL", ["Zq7mLp2vB9x", "second9TAIL"]),
    "a function": (
        "main.tf",
        'resource "aws_db_instance" "db" {\n  password = format("%s-%s", "Zq7mLp2v", "B9xTAIL77")\n}\n',
        ["Zq7mLp2v", "B9xTAIL77"],
    ),
    "decoded base64": (
        "main.tf",
        'resource "aws_db_instance" "db" {\n'
        f'  password = base64decode("{base64.b64encode(PW.encode()).decode()}")\n}}\n',
        [base64.b64encode(PW.encode()).decode()],
    ),
    "the last line of a key": ("main.tf", f'resource "tls_self" "k" {{\n  key = <<EOF\n{PEM}EOF\n}}\n', ["last+LINE"]),
    "a resource without an instance": (
        "main.tf",
        f'resource "aws_db_instance" "none" {{\n  count    = 0\n  password = "{PW}"\n}}\n'
        'resource "aws_s3_bucket_acl" "a" {\n  acl = "public-read"\n}\n',
        [PW],
    ),
}


@pytest.mark.parametrize("name", SPELLINGS)
def test_a_report_does_not_show_a_secret_however_it_is_spelt(name: str, tmp_path: Path) -> None:
    file, text, hidden = SPELLINGS[name]
    if file == "app.yaml":
        text = f"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: app\ndata:\n  password: {text}\n"
    result = run(tmp_path, {file: text})
    everything = shown(result)
    if name != "a resource without an instance":
        assert places(result)
    assert not [part for part in hidden if part in everything]


def test_the_first_of_two_equal_keys_is_masked_as_well(tmp_path: Path) -> None:
    text = (
        f"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: app\ndata:\n  password: {PW}\n  password: x7Kq9vR2pLm4\n"
    )
    result = run(tmp_path, {"app.yaml": text})
    assert PW not in shown(result)


def test_evidence_of_a_custom_rule_is_masked_before_it_is_cut(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    rule = {
        "id": "CS-MY-001",
        "title": "Script",
        "severity": "LOW",
        "category": "Secrets",
        "source": "terraform",
        "resource_types": ["aws_instance"],
        "description": "d",
        "rationale": "r",
        "remediation": "r",
        "fix_snippet": "f",
        "references": ["r"],
        "fail_when": {"path": "user_data", "exists": True},
    }
    (rules / "one.yaml").write_text(json.dumps(rule), encoding="utf-8")
    for width in range(92, 122, 3):
        lines = "x" * width
        folder = tmp_path / f"w{width}"
        text = f'resource "aws_instance" "a" {{\n  user_data = "{lines} password={PW} end"\n}}\n'
        result = run(folder, {"main.tf": text}, Config(rules_dir=str(rules)))
        assert "CS-MY-001" in {f.rule_id for f in result.findings}
        blob = shown(result) + "".join(f.evidence + f.message for f in result.findings)
        assert PW[:5] not in blob, width


def test_notices_hold_no_credentials(tmp_path: Path) -> None:
    terraform = 'module "m" {\n  source = "git::https://oauth2:' + TOKEN + '@git.internal/repo.git?ref=v1.2"\n}\n'
    terraform += 'module "n" {\n  source = "git::ssh://git@git.internal/b.git?sshkey=LS0tLS1CRUdJTiBPUEVO&ref=v3"\n}\n'
    broken = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\ndata:\n  password: *S3cr3tPass99\n"
    result = run(tmp_path, {"main.tf": terraform, "a.yaml": broken})
    assert len(result.notices) == 3
    everything = shown(result) + "".join(n.message for n in result.notices)
    assert not [part for part in (TOKEN, "S3cr3tPass99", "LS0tLS1CRUdJTiBPUEVO") if part in everything]
    assert "git::https://git.internal/repo.git?ref=v1.2" in everything
    assert "git::ssh://git.internal/b.git?ref=v3" in everything


def test_a_password_that_is_also_a_name_masks_no_names(tmp_path: Path) -> None:
    text = block(
        """
        resource "aws_db_instance" "postgres" {
          identifier          = "postgres"
          publicly_accessible = true
          password            = "postgres"
        }
        """
    )
    result = run(tmp_path, {"main.tf": text})
    assert ("CS-SEC-004", 4) in places(result)
    report = build_report(result, Config(), excerpts=True)
    assert {f["resource"] for f in report["findings"]} == {"aws_db_instance.postgres"}
    assert 'resource "aws_db_instance" "postgres" {' in {
        row["text"] for f in report["findings"] for row in f["excerpt"]
    }
    lines = [row["text"] for f in report["findings"] for row in f["excerpt"] if row["line"] == 4]
    assert lines and not [text for text in lines if "postgres" in text]


def test_an_odd_secret_does_not_end_the_scan(tmp_path: Path) -> None:
    odd = "apiVersion: v1\nkind: Secret\nmetadata:\n  name: a\ntype: [Opaque]\ndata: {a: [1], b: {c: d}, 3: x}\n"
    bucket = 'resource "aws_s3_bucket_acl" "a" {\n  acl = "public-read"\n}\n'
    result = run(tmp_path, {"odd.yaml": odd, "main.tf": bucket})
    assert "CS-AWS-001" in {f.rule_id for f in result.findings}


# --------------------------------------------------------------------------- the baseline


def recorded(folder: Path, before: str, after: str, file: str) -> list[bool]:
    """Whether each secret of the later version counts as known when the earlier one was recorded."""
    from configsentry.suppress import write_baseline

    result = run(folder, {file: before})
    write_baseline(folder / "known.json", result)
    later = run(folder, {file: after}, Config(baseline="known.json"))
    found = [f for f in later.findings if f.rule_id in SECRET_RULES]
    return [f.baselined for f in sorted(found, key=lambda f: (f.location.file, f.location.start_line))]


def pod(*pairs: tuple[str, str]) -> str:
    env = "".join(f"        - name: {name}\n          value: {value}\n" for name, value in pairs)
    head = (
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: app\nspec:\n  containers:\n    - name: app\n      image: app:1\n"
    )
    return f"{head}      env:\n{env}"


def test_a_new_secret_is_not_covered_by_a_recorded_one(tmp_path: Path) -> None:
    old = ("DB_PASSWORD", "hunter22")
    other = "AKIA" + "FIXTUREFIXTURE08"
    cases = {
        "another name and value": (pod(old), pod(("SMTP_PASSWORD", "letmein1")), [False]),
        "another name": (pod(old), pod(("SMTP_PASSWORD", "hunter22")), [False]),
        "another value of the same length": (pod(old), pod(("DB_PASSWORD", "letmein1")), [False]),
        "one more in front": (pod(old), pod(("SMTP_PASSWORD", "letmein1"), old), [False, True]),
        "another key id": (pod(("A_ID", KEY)), pod(("B_ID", other)), [False]),
        "the same in another order": (
            pod(old, ("SMTP_PASSWORD", "letmein1")),
            pod(("SMTP_PASSWORD", "letmein1"), ("LEVEL", "info"), old),
            [True, True],
        ),
    }
    for number, (name, (before, after, expected)) in enumerate(cases.items()):
        assert recorded(tmp_path / str(number), before, after, "pod.yaml") == expected, name


def test_a_new_key_in_a_script_is_not_covered_by_a_recorded_one(tmp_path: Path) -> None:
    before = script(f"export A={KEY}")
    after = script("export A=" + "AKIA" + "FIXTUREFIXTURE08")
    assert recorded(tmp_path, before, after, "main.tf") == [False]
    assert recorded(tmp_path / "same", before, script("echo moved", f"export A={KEY}"), "main.tf") == [True]

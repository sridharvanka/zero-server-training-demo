import test from "node:test";
import assert from "node:assert/strict";
import { redactText } from "./redactor-core.js";

test("redacts full AWS secret access key containing slashes without partial leakage", () => {
    const input = "aws_secret = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    const output = redactText(input);
    assert.equal(output, "aws_secret = [REDACTED_SECRET]");
    assert.ok(!output.includes("wJalrXUtnFEMI"));
    assert.ok(!output.includes("bPxRfiCYEXAMPLEKEY"));
});

test("redacts quoted AWS secret access key and access key ID", () => {
    const input = [
        'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"',
        'AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"'
    ].join("\n");
    const output = redactText(input);
    assert.equal(
        output,
        'AWS_ACCESS_KEY_ID = "[REDACTED_SECRET]"\nAWS_SECRET_ACCESS_KEY = "[REDACTED_SECRET]"'
    );
});

test("does not over-redact timestamps, hosts, ports, usernames, regions, or plain URLs", () => {
    const input = [
        "Meeting at 10am with admin_postgres_prod on cluster-production-01.internal.net:5432",
        'DB_HOST = "cluster-production-01.internal.net"',
        'DB_USER = "admin_postgres_prod"',
        'api_url: "https://api.openai.com/v1"',
        'const node_location = "us-east-1";'
    ].join("\n");
    const output = redactText(input, { predictSecret: () => 0.99 });
    assert.equal(output, input);
});

test("redacts only the password inside PostgreSQL connection strings", () => {
    const input = 'CONN_STRING = "postgresql://admin_postgres_prod:db_password_xyz9183@cluster-production-01.internal.net:5432/main_db"';
    const output = redactText(input);
    assert.equal(
        output,
        'CONN_STRING = "postgresql://admin_postgres_prod:[REDACTED_SECRET]@cluster-production-01.internal.net:5432/main_db"'
    );
});

test("redacts Stripe/OpenAI API keys and DB_PASS values", () => {
    const input = [
        'api_key: "sk_live_51Ny8bX2e83js",',
        'DB_PASS = "db_password_xyz9183"'
    ].join("\n");
    const output = redactText(input);
    assert.equal(
        output,
        'api_key: "[REDACTED_SECRET]",\nDB_PASS = "[REDACTED_SECRET]"'
    );
});

test("respects explicit user training labels and classifier generalization for custom node IDs", () => {
    const input = 'config.secret_id = "alpha_node_4";\nconfig.backup_secret_id = "beta_node_9";';
    const before = redactText(input, { predictSecret: () => 0.2 });
    assert.equal(before, input);

    const after = redactText(input, {
        dataset: [{ token: "alpha_node_4", followsAssignment: true, label: "secret" }],
        predictSecret: (token, follows) => (follows && /_node_\d+$/.test(token) ? 0.92 : 0.1)
    });
    assert.equal(
        after,
        'config.secret_id = "[REDACTED_SECRET]";\nconfig.backup_secret_id = "[REDACTED_SECRET]";'
    );
});

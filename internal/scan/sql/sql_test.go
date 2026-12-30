package sql

import (
	"fmt"
	"strings"
	"testing"
)

func got(src string) string {
	var out []string
	for _, f := range Scan([]byte(src)) {
		out = append(out, fmt.Sprintf("%d %s %s.%s %s %d %s", f.Line, f.RuleID, f.Table, f.Column, f.ColType, f.Length, f.Confidence))
	}
	return strings.Join(out, "\n")
}

func TestColumns(t *testing.T) {
	for _, tc := range []struct{ name, src, want string }{
		{"one line", "CREATE TABLE k (id INT, wrapped_key VARBINARY(256) NOT NULL, note TEXT);", "1 SQL-WRAPPED k.wrapped_key VARBINARY 256 medium"},
		{"pg_dump", "CREATE TABLE public.devices (\n    id bigint NOT NULL,\n    public_key character varying(500),\n    signature bytea\n);\n", "3 SQL-PUBKEY devices.public_key CHARACTER VARYING 500 low\n4 SQL-SIG devices.signature BYTEA 0 low"},
		{"SQL Server", "CREATE TABLE [dbo].[Tokens] (\n  [AccessToken] NVARCHAR(MAX) NULL,\n  [encrypted_key] varbinary(max)\n)\nGO\n", "2 SQL-TOKEN Tokens.AccessToken NVARCHAR 0 low\n3 SQL-WRAPPED Tokens.encrypted_key VARBINARY 0 low"},
		{"comments", "/* CREATE TABLE a (\n signature BLOB\n); */\nCREATE TABLE b (\n  -- signature BLOB,\n  id INT /* , jwt TEXT */\n);\n", ""},
		{"alter", "ALTER TABLE users ADD COLUMN IF NOT EXISTS public_key TEXT;\nALTER TABLE ONLY app.docs\n  ADD COLUMN note TEXT,\n  ADD COLUMN signature VARCHAR(256);\nALTER TABLE docs ALTER COLUMN jws TYPE varchar(4096);\nALTER TABLE docs MODIFY sig BINARY(64);\nALTER TABLE t ADD (enc_dek RAW(512), x INT);\n",
			"1 SQL-PUBKEY users.public_key TEXT 0 low\n4 SQL-SIG docs.signature VARCHAR 256 low\n5 SQL-SIG docs.jws VARCHAR 4096 low\n6 SQL-SIG docs.sig BINARY 64 low\n7 SQL-WRAPPED t.enc_dek RAW 512 medium"},
		{"Django sessions are not wrapped keys", "CREATE TABLE \"django_session\" (\"session_key\" varchar(40) NOT NULL PRIMARY KEY, \"session_data\" text NOT NULL);", ""},
		{"a session key in binary is one", "CREATE TABLE s (session_key BINARY(256));", "1 SQL-WRAPPED s.session_key BINARY 256 medium"},
		{"facts about a value are not the value", "CREATE TABLE t (public_key_id VARCHAR(36), certificate_url TEXT, signature_date VARCHAR(10), jwt_id CHAR(36), public_key_hash CHAR(64));", ""},
		{"things that are not cryptographic", "CREATE TABLE email_templates (signature TEXT);\nCREATE TABLE course_results (certificate VARCHAR(80));\nCREATE TABLE d (signature VARCHAR(255) COMMENT 'scanned image');\n", ""},
		{"a word that only contains a trap word", "CREATE TABLE biometrics (handshake_signature VARBINARY(256));", "1 SQL-SIG biometrics.handshake_signature VARBINARY 256 low"},
		{"text in data", "INSERT INTO n VALUES ('CREATE TABLE x (signature BLOB)');", ""},
		{"composite key and check", "CREATE TABLE a (id INT, CHECK (length(sig) > 0), PRIMARY KEY (id, sig), sig BYTEA);", "1 SQL-SIG a.sig BYTEA 0 low"},
	} {
		if g := got(tc.src); g != tc.want {
			t.Errorf("%s:\n got  %q\n want %q", tc.name, g, tc.want)
		}
	}
}

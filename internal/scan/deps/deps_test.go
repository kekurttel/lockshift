package deps

import (
	"fmt"
	"strings"
	"testing"
)

func got(fs []Finding) string {
	var out []string
	for _, f := range fs {
		out = append(out, fmt.Sprintf("%d %s@%s %s", f.Line, f.Package, f.Version, f.Class))
	}
	return strings.Join(out, "\n")
}

func TestLockAndManifestFormats(t *testing.T) {
	for _, tc := range []struct{ file, src, want string }{
		{"package-lock.json", `{"lockfileVersion":3,"packages":{"":{"name":"x"},
"node_modules/a/node_modules/jose":{"version":"2.0.6"},
"node_modules/jose":{"version":"5.2.0"},
"node_modules/tok":{"name":"jsonwebtoken","version":"9.0.2"}}}`, "2 jose@2.0.6 J\n3 jose@5.2.0 J\n4 jsonwebtoken@9.0.2 J"},
		{"npm-shrinkwrap.json", `{"lockfileVersion":1,"dependencies":{
"a":{"version":"1.0.0","dependencies":{
"elliptic":{"version":"6.5.4"}}},
"t":{"version":"npm:jose@4.1.0"}}}`, "3 elliptic@6.5.4 C\n4 jose@4.1.0 J"},
		{"yarn.lock", "# yarn lockfile v1\n\n\"@nestjs/jwt@^10.0.0\", \"@nestjs/jwt@^10.1.0\":\n  version \"10.2.0\"\n  dependencies:\n    jsonwebtoken \"9.0.2\"\n\njose@^4.0.0:\n  version \"4.15.4\"\n", "3 @nestjs/jwt@10.2.0 J\n8 jose@4.15.4 J"},
		{"yarn.lock", "__metadata:\n  version: 8\n\n\"jose@npm:^5.0.0\":\n  version: 5.2.0\n  resolution: \"jose@npm:5.2.0\"\n\n\"tok@npm:jsonwebtoken@^9.0.0\":\n  version: 9.0.2\n", "4 jose@5.2.0 J\n8 jsonwebtoken@9.0.2 J"},
		{"pnpm-lock.yaml", "lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n      jose:\n        version: 5.2.0\n\npackages:\n\n  '@nestjs/jwt@10.2.0':\n    resolution: {integrity: x}\n\n  jose@5.2.0:\n    resolution: {integrity: x}\n", "11 @nestjs/jwt@10.2.0 J\n14 jose@5.2.0 J"},
		{"pnpm-lock.yaml", "lockfileVersion: 5.4\npackages:\n\n  /@nestjs/jwt/10.2.0_abc:\n    dev: false\n\n  /jose/4.1.0:\n    dev: false\n", "4 @nestjs/jwt@10.2.0 J\n7 jose@4.1.0 J"},
		{"bun.lock", "{\n  \"lockfileVersion\": 1,\n  \"packages\": {\n    \"jose\": [\"jose@5.2.0\", \"\", {}, \"sha512-x\"],\n    \"@nestjs/jwt\": [\"@nestjs/jwt@10.2.0\", \"\", {}, \"\"],\n  }\n}\n", "4 jose@5.2.0 J\n5 @nestjs/jwt@10.2.0 J"},
		{"package.json", "{\"dependencies\":{\n\"jose\":\"^5\"},\"devDependencies\":{\n\"node-forge\":\"1.x\"}}", "2 jose@^5 J\n3 node-forge@1.x C"},
		{"Pipfile.lock", "{\"default\":{\n\"cryptography\":{\"version\":\"==42.0.5\"}},\"develop\":{\n\"python-jose\":{\"version\":\"==3.3.0\"}}}", "2 cryptography@42.0.5 T\n3 python-jose@3.3.0 W"},
		{"poetry.lock", "[[package]]\nname = \"cryptography\"\nversion = \"42.0.5\"\n\n[package.dependencies]\nrsa = \">=4\"\n", "3 cryptography@42.0.5 T"},
		{"pylock.toml", "lock-version = \"1.0\"\n[[packages]]\nname = \"pyjwt\"\nversion = \"2.8.0\"\n", "4 pyjwt@2.8.0 J"},
		{"requirements/prod.txt", "-r base.txt\nPyCryptodome==3.20.0 \\\n    --hash=sha256:aa\npyjwt[crypto]>=2,<3 ; python_version > '3.8'\nliboqs_python\n", "2 PyCryptodome@3.20.0 C\n4 pyjwt@2 J\n5 liboqs_python@ P"},
		{"pyproject.toml", "[project]\nname = \"rsa\"\nkeywords = [\n  \"ecdsa\",\n]\ndependencies = [\"cryptography>=42\", \"pyjwt\"]\n\n[project.optional-dependencies]\nssh = [\n  \"paramiko~=3.4\", # ssh\n]\n[tool.poetry.group.dev.dependencies]\npynacl = {version = \"^1.5\"}\n", "6 cryptography@42 T\n6 pyjwt@ J\n10 paramiko@3.4 T\n13 pynacl@1.5 C"},
		{"Cargo.toml", "[package]\nname = \"rsa\"\n[features]\nring = [\"rustls/ring\"]\n[dependencies]\nrustls = { version = \"0.23\", default-features = false }\nx = { package = \"p256\", version = \"0.13\" }\n[dependencies.openssl]\nversion = \"0.10\"\nfeatures = [\"vendored\"]\n", "6 rustls@0.23 T\n7 p256@0.13 C\n8 openssl@0.10 T"},
		{"pom.xml", "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\n<project><properties><jjwt>0.12.5</jjwt></properties>\n<dependencyManagement><dependencies><dependency><groupId>org.bouncycastle</groupId>\n<artifactId>bcprov-jdk18on</artifactId><version>1.78</version></dependency></dependencies></dependencyManagement>\n<dependencies><dependency><groupId>io.jsonwebtoken</groupId>\n<artifactId>jjwt-api</artifactId><version>${jjwt}</version></dependency></dependencies>\n<!-- M\xfcller --></project>", "4 org.bouncycastle:bcprov-jdk18on@1.78 C\n6 io.jsonwebtoken:jjwt-api@0.12.5 J"},
		{"gradle.lockfile", "# comment\ncom.auth0:java-jwt:4.4.0=compileClasspath,runtimeClasspath\nempty=\n", "2 com.auth0:java-jwt@4.4.0 J"},
		{"build.gradle.kts", "dependencies {\n  implementation(\"com.auth0:java-jwt:4.4.0\")\n  // implementation(\"org.bitbucket.b_c:jose4j:0.9\")\n}\n", "2 com.auth0:java-jwt@4.4.0 J"},
		{"libs.versions.toml", "[versions]\njwt = \"4.4.0\"\n[libraries]\njwt = { module = \"com.auth0:java-jwt\", version.ref = \"jwt\" }\n", "4 com.auth0:java-jwt@4.4.0 J"},
		{"Api.csproj", "<Project>\n<ItemGroup>\n<PackageReference Version=\"2.3.1\" Include=\"BouncyCastle.Cryptography\" />\n<PackageReference Include=\"System.IdentityModel.Tokens.Jwt\">\n<Version>7.0.0</Version>\n</PackageReference></ItemGroup></Project>", "3 BouncyCastle.Cryptography@2.3.1 C\n4 System.IdentityModel.Tokens.Jwt@7.0.0 J"},
		{"packages.config", "<packages>\n<package id=\"Portable.BouncyCastle\" version=\"1.9.0\" />\n</packages>", "2 Portable.BouncyCastle@1.9.0 W"},
		{"composer.lock", "{\"packages\":[],\"packages-dev\":[\n{\"name\":\"phpseclib/phpseclib\",\"version\":\"3.0.36\"}]}", "2 phpseclib/phpseclib@3.0.36 C"},
		{"Gemfile", "gem \"jwt\", \"~> 2.8\"\n# gem \"rbnacl\"\n", "1 jwt@~> 2.8 J"},
		{"conan.lock", "{\n \"requires\": [\n  \"openssl/3.0.13#abc%1.0\"\n ]\n}", "3 openssl@3.0.13 T"},
		{"vendor/modules.txt", "# golang.org/x/crypto v0.21.0\n## explicit\ngolang.org/x/crypto/ssh\n", "1 golang.org/x/crypto@v0.21.0 T"},
	} {
		typ := DetectType(tc.file)
		if typ == "" {
			t.Errorf("%s is not recognised", tc.file)
			continue
		}
		for run := 0; run < 5; run++ { // map order must not show
			fs, _, err := Scan(typ, []byte(tc.src))
			if g := got(fs); err != nil || g != tc.want {
				t.Errorf("%s: err=%v\n got  %q\n want %q", tc.file, err, g, tc.want)
				break
			}
		}
	}
}

func TestGoMod(t *testing.T) {
	src := "module x\n\ngo 1.23.4\n\ntoolchain go1.27.5\n\nrequire (\n\tgolang.org/x/crypto v0.21.0 // indirect\n)\n\nexclude golang.org/x/crypto v0.1.0\n\nreplace golang.org/x/crypto => ../fork\n"
	fs, meta, _ := Scan("gomod", []byte(src))
	if g := got(fs); g != "8 golang.org/x/crypto@ T" {
		t.Errorf("replace/exclude not honoured: %q", g)
	}
	if meta.GoVersion != "1.23.4" || meta.Line != 3 || meta.GodebugDisable {
		t.Errorf("go line: %+v", meta)
	}
	for setting, disabled := range map[string]bool{"tlsmlkem=0": true, "tlssecpmlkem=0": false, "tlsmlkem=1": false} {
		_, meta, _ := Scan("gomod", []byte("module x\ngo 1.26\ngodebug (\n\tmadvdontneed=1\n\t"+setting+"\n)\n"))
		if meta.GodebugDisable != disabled {
			t.Errorf("%s in a godebug block: disabled=%v", setting, meta.GodebugDisable)
		}
	}
	if _, meta, _ := Scan("gomod", []byte("module x\ngo 1.26\ngodebug default=go1.22\n")); meta.GoVersion != "1.22" || meta.Line != 3 {
		t.Errorf("godebug default: %+v", meta)
	}
}

func TestBrokenLockFileIsAnError(t *testing.T) {
	for _, typ := range []string{"npm-lock", "npm-manifest", "composer-lock", "nuget-lock", "pipfile-lock", "maven", "nuget-csproj"} {
		if _, _, err := Scan(typ, []byte("{\n<<<<<<< HEAD\n")); err == nil {
			t.Errorf("%s: a file with a merge conflict was read as empty", typ)
		}
	}
}

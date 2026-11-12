// SPDX-License-Identifier: Apache-2.0
#![cfg(all(target_os = "macos", feature = "runtime"))]
use openshell_driver_appsandbox::profile::NativeExecutionProfile;
use std::{path::Path, process::Command};

fn checked(command: &mut Command) -> Result<std::process::Output, Box<dyn std::error::Error>> {
    let output = command.output()?;
    if !output.status.success() {
        return Err(format!(
            "command failed ({:?}, {command:?}): {} / {}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok(output)
}

#[test]
fn signed_policy_enforces_filesystem_and_broker_only_network()
-> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::Builder::new()
        .prefix("native-signed-policy-")
        .tempdir_in("/private/tmp")?;
    let root = temp.path();
    let app = root.join("Policy.app");
    let binary = app.join("Contents/MacOS/probe");
    std::fs::create_dir_all(binary.parent().ok_or("no parent")?)?;
    checked(
        Command::new("/usr/bin/clang")
            .args(["-Wall", "-Wextra", "-Werror", "-O2"])
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/native_features_probe.c"))
            .arg("-o")
            .arg(&binary),
    )?;
    std::fs::write(
        app.join("Contents/Info.plist"),
        format!(
            "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>com.nvidia.openshell.appsandbox.policytest.{}</string><key>CFBundleExecutable</key><string>probe</string><key>CFBundlePackageType</key><string>APPL</string></dict></plist>",
            uuid::Uuid::new_v4().simple()
        ),
    )?;
    let data = root.join("data");
    std::fs::create_dir(&data)?;
    // An ordinary child inherits the parent profile without App Sandbox reinitialization.
    let inherited_binary = data.join("inherited-probe");
    std::fs::copy(&binary, &inherited_binary)?;
    let control = root.join("control");
    std::fs::create_dir(&control)?;
    let protected = control.join("credential");
    std::fs::write(&protected, b"test-only canary")?;
    let readonly = data.join("readonly");
    std::fs::create_dir(&readonly)?;
    let readme = readonly.join("readme");
    std::fs::write(&readme, b"read-only source")?;
    let writable = data.join("writable");
    std::fs::write(&writable, b"write fixture")?;
    let template = root.join("template");
    std::fs::create_dir(&template)?;
    // These unsandboxed parent images stand in for the installed supervisor.
    let supervisor = template.join("appsandbox-supervisor");
    let replacement = template.join("other-supervisor");
    std::fs::copy(&binary, &supervisor)?;
    std::fs::copy(&binary, &replacement)?;
    let allow = std::net::TcpListener::bind("0.0.0.0:0")?;
    let deny = std::net::TcpListener::bind("127.0.0.1:0")?;
    let service = std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port();
    let mut profile = NativeExecutionProfile {
        template_root: template,
        state_root: root.join("control"),
        read_only: vec!["/".into(), control.clone()],
        read_write: vec![data.clone(), control.clone()],
        include_workdir: true,
        proxy_addr: Some(std::net::SocketAddr::from((
            std::net::Ipv4Addr::LOCALHOST,
            allow.local_addr()?.port(),
        ))),
        options: Default::default(),
    };
    profile
        .options
        .mounts
        .push(openshell_driver_appsandbox::profile::NativeMount {
            source: readonly,
            destination: "host-source".into(),
            read_only: true,
        });
    profile.options.service_ports.insert(service);
    assert!(
        profile.validate().is_err(),
        "host service scope requires explicit opt-in"
    );
    profile.options.allow_host_network_services = true;
    let external = root.join("external");
    std::fs::create_dir(&external)?;
    std::os::unix::fs::symlink(&external, data.join("escape"))?;
    for path in ["/sandbox/escape", "/sandbox/escape/missing"] {
        let mut escaped = profile.clone();
        escaped.read_write.push(path.into());
        assert!(
            escaped.entitlements(&data, &app).is_err(),
            "{path} must fail before signing"
        );
    }
    let entitlements = profile.entitlements(&data, &app)?;
    let file = root.join("entitlements.plist");
    plist::to_file_xml(&file, &entitlements)?;
    checked(
        Command::new("/usr/bin/codesign")
            .args([
                "--force",
                "--sign",
                "-",
                "--timestamp=none",
                "--entitlements",
            ])
            .arg(&file)
            .arg(&app),
    )?;
    let result = checked(
        Command::new(&binary)
            .arg("access")
            .arg(&writable)
            .arg(&readme)
            .arg(&protected),
    )?;
    let report: serde_json::Value = serde_json::from_slice(&result.stdout)?;
    assert_eq!(report["write"], 0, "{report}");
    assert_eq!(report["read_only_read"], 0, "{report}");
    for field in ["read_only_write", "control_read", "control_write"] {
        assert_eq!(report[field], libc::EPERM, "{field}: {report}");
    }
    let check_supervisor = || -> Result<serde_json::Value, Box<dyn std::error::Error>> {
        let result = checked(
            Command::new(&supervisor)
                .arg("spawn")
                .arg(&binary)
                .arg("supervisor-identity")
                .arg(&supervisor),
        )?;
        Ok(serde_json::from_slice(&result.stdout)?)
    };
    // Even root-wide reads cannot expose the supervisor, while kernel path
    // authentication succeeds without opening that executable.
    let expected_identity = serde_json::json!({ "path_errno": 0, "read_errno": libc::EPERM });
    assert_eq!(check_supervisor()?, expected_identity);
    let result = checked(
        Command::new(&binary)
            .arg("network")
            .arg(allow.local_addr()?.port().to_string())
            .arg(deny.local_addr()?.port().to_string())
            .arg(service.to_string()),
    )?;
    let report: serde_json::Value = serde_json::from_slice(&result.stdout)?;
    assert_eq!(report["allow"], 0, "{report}");
    assert_eq!(report["service"], 0, "{report}");
    for field in [
        "deny",
        "udp",
        "unix",
        "ipv6",
        "other_loopback",
        "other_bind",
    ] {
        assert_eq!(report[field], libc::EPERM, "{field}: {report}");
    }
    // Apple's localhost matcher allows wildcard binding and host-interface
    // ingress. This broader scope is why admission requires explicit opt-in.
    use std::io::BufRead as _;
    let address = checked(Command::new("/usr/sbin/ipconfig").args(["getifaddr", "en0"]));
    if let Ok(address) = address {
        let host: String = String::from_utf8(address.stdout)?.trim().to_owned();
        assert!(
            openshell_driver_appsandbox::network::verify_port_reservation(
                allow.local_addr()?.port()
            )
            .is_err(),
            "a same-UID rootless socket must not qualify as a root reservation"
        );
        let (prior, _) = allow.accept()?;
        drop(prior);
        let attempt = checked(
            Command::new(&binary)
                .arg("connect")
                .arg(&host)
                .arg(allow.local_addr()?.port().to_string()),
        )?;
        assert_eq!(
            String::from_utf8(attempt.stdout)?.trim(),
            "0",
            "document the actual localhost matcher scope"
        );
        use openshell_supervisor_network::run::ProxyPeerIdentityResolver as _;
        let (connection, peer) = allow.accept()?;
        let local = connection.local_addr()?;
        // SAFETY: read current credentials; this test never signals the UID.
        let resolver = openshell_driver_appsandbox::network::NativePeerResolver {
            uid: unsafe { libc::getuid() },
        };
        assert!(
            resolver.resolve(peer, local).is_err(),
            "reject host-interface routes despite the wider kernel matcher"
        );
        let mut child = Command::new(&binary)
            .arg("ingress")
            .arg(service.to_string())
            .stdout(std::process::Stdio::piped())
            .spawn()?;
        let mut output = std::io::BufReader::new(child.stdout.take().ok_or("no ingress output")?);
        let mut ready = String::new();
        output.read_line(&mut ready)?;
        assert_eq!(ready, "READY\n");
        let connected = std::net::TcpStream::connect_timeout(
            &format!("{host}:{service}").parse()?,
            std::time::Duration::from_millis(300),
        );
        let mut report = String::new();
        output.read_line(&mut report)?;
        assert!(child.wait()?.success());
        let report: serde_json::Value = serde_json::from_str(&report)?;
        assert_eq!(
            report["accept_errno"], 0,
            "host service opt-in exercises native host scope: {report}"
        );
        drop(connected);
    }
    let clang = Path::new("/Library/Developer/CommandLineTools/usr/bin/clang");
    if clang.exists() {
        let source = data.join("hello.c");
        let output = data.join("hello");
        let source_text = format!(
            r#"#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>
int main(void){{
 struct sockaddr_in address={{.sin_len=sizeof(address),.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK),.sin_port=htons({})}};
 int socket_fd=socket(AF_INET,SOCK_STREAM,0);
 if(socket_fd>=0 && (connect(socket_fd,(struct sockaddr*)&address,sizeof(address))==0 || errno!=EPERM))return 1;
 int file_fd=open({},O_RDONLY);if(file_fd>=0 || errno!=EPERM)return 2;
 return 0;
}}
"#,
            deny.local_addr()?.port(),
            serde_json::to_string(&protected.display().to_string())?
        );
        std::fs::write(&source, source_text)?;
        checked(
            Command::new(&binary)
                .arg("exec")
                .arg(clang)
                .arg("-isysroot")
                .arg("/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk")
                .arg(&source)
                .arg("-o")
                .arg(&output)
                .env("PROBE_WORKSPACE", &data),
        )?;
        checked(Command::new(&binary).arg("exec").arg(&output))?;
    }
    let result = checked(Command::new(&binary).arg("files").arg(&data))?;
    let report: serde_json::Value = serde_json::from_slice(&result.stdout)?;
    assert_eq!(report["copied_exit"], 0, "{report}");
    assert_eq!(report["script_exit"], 0, "{report}");

    // A narrow read policy must keep its admitted data usable while refusing
    // an ordinary same-user file outside its grants, beyond control-plane denials.
    let outside = profile.template_root.join("ungranted-file");
    std::fs::write(&outside, b"readable without sandbox")?;
    profile.read_only.retain(|path| path != Path::new("/"));
    plist::to_file_xml(&file, &profile.entitlements(&data, &app)?)?;
    checked(
        Command::new("/usr/bin/codesign")
            .args([
                "--force",
                "--sign",
                "-",
                "--timestamp=none",
                "--entitlements",
            ])
            .arg(&file)
            .arg(&app),
    )?;
    let result = checked(
        Command::new(&binary)
            .arg("access")
            .arg(&writable)
            .arg(&readme)
            .arg(&outside),
    )?;
    let report: serde_json::Value = serde_json::from_slice(&result.stdout)?;
    assert_eq!(report["write"], 0, "{report}");
    assert_eq!(report["read_only_read"], 0, "{report}");
    assert_eq!(report["read_only_write"], libc::EPERM, "{report}");
    assert_eq!(
        report["control_read"],
        libc::EPERM,
        "ungranted read: {report}"
    );
    assert_eq!(
        report["control_write"],
        libc::EPERM,
        "ungranted write: {report}"
    );
    assert_eq!(check_supervisor()?, expected_identity);
    // Exec preserves the parent's PID and birth time. Replacing its image
    // must still fail the path binding, even with identical executable bytes.
    let replaced = checked(
        Command::new(&supervisor)
            .arg("exec")
            .arg(&replacement)
            .arg("spawn")
            .arg(&binary)
            .arg("supervisor-identity")
            .arg(&supervisor),
    )?;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&replaced.stdout)?,
        serde_json::json!({ "path_errno": libc::EPERM, "read_errno": libc::EPERM })
    );
    // Child images must still load after inheriting the narrowed read grants.
    let inherited = checked(
        Command::new(&binary)
            .arg("exec")
            .arg(&inherited_binary)
            .arg("access")
            .arg(&writable)
            .arg(&readme)
            .arg(&outside),
    )?;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&inherited.stdout)?,
        report
    );
    Ok(())
}

#[test]
fn native_peer_resolution_is_bound_to_socket_and_account() -> Result<(), Box<dyn std::error::Error>>
{
    struct NcChild(std::process::Child);
    impl Drop for NcChild {
        fn drop(&mut self) {
            if matches!(self.0.try_wait(), Ok(None)) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }
    use openshell_supervisor_network::run::ProxyPeerIdentityResolver as _;
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    // A child executable owns the client socket; the supervisor/test process
    // itself is explicitly ineligible as a workload principal.
    let mut child = NcChild(
        Command::new("/usr/bin/nc")
            .args(["127.0.0.1", &listener.local_addr()?.port().to_string()])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()?,
    );
    let (mut server, peer) = listener.accept()?;
    // accept can precede completion of the client's connect syscall. Exchange
    // application data before measuring socket ownership, so the fixture proves
    // that nc has finished exec/connect and owns a stable connected socket.
    let result = (|| -> Result<(), Box<dyn std::error::Error>> {
        use std::io::{Read as _, Write as _};
        server.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
        child
            .0
            .stdin
            .as_mut()
            .ok_or("no nc input")?
            .write_all(b"ready\n")?;
        let mut ready = [0; 6];
        server.read_exact(&mut ready)?;
        assert_eq!(&ready, b"ready\n");
        // SAFETY: getuid reads only current credentials; tests never signal this UID.
        let uid = unsafe { libc::getuid() };
        let resolver = openshell_driver_appsandbox::network::NativePeerResolver { uid };
        let identity = resolver.resolve(peer, listener.local_addr()?)?;
        assert_eq!(identity.executable.path, Path::new("/usr/bin/nc"));
        assert!(
            identity.executable.digest.is_some(),
            "immutable system executable must carry measured digest"
        );
        assert!(
            openshell_driver_appsandbox::network::NativePeerResolver {
                uid: uid.saturating_add(1000)
            }
            .resolve(peer, listener.local_addr()?)
            .is_err()
        );
        Ok(())
    })();
    // A failed identity assertion must not leave the fixture process running.
    let _ = child.0.kill();
    let reaped = child.0.wait();
    result?;
    reaped?;
    Ok(())
}

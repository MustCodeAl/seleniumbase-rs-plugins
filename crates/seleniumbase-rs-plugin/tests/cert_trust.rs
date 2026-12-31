//! Integration tests for scoped CA SPKI trust (`LaunchSettings::trusted_ca_spkis`,
//! `Capability::LaunchCertTrust`, `switch_policy`, and pure-Rust X.509 pin helpers).

use seleniumbase_rs_plugin::{
    BrowserFamily, Capability, CapabilitySet, Category, Enforcement, Engine, HostInfo,
    LaunchContext, LaunchSettings, Metadata, Plugin, PluginError, PluginSet, Risk, async_trait,
    spki_sha256_pin_from_cert_bytes, switch_policy,
};
use seleniumbase_rs_plugin_testing::block_on;

const EC_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBZDCCAQqgAwIBAgIUFpfadN8NrdK6ewsMKgCQzLDmFK8wCgYIKoZIzj0EAwIw
GDEWMBQGA1UEAwwNVGVzdCBQcm94eSBDQTAeFw0yNjEyMjMyMDE3MDJaFw0zNjEy
MjAyMDE3MDJaMBgxFjAUBgNVBAMMDVRlc3QgUHJveHkgQ0EwWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAARCFLwp/arUexEaN76UvJ/iFP9f9rRP8FNGpAZ8BPUbuUhT
geumu6TX8/2Qgn3VdMAiSsEb0Vj2uAJSytRkcu4AozIwMDAdBgNVHQ4EFgQUbD0a
sxNPMDeDywWTTgNlMLlZSB0wDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNI
ADBFAiEA1yzDlzHhQVgNuLpqIm176noJRkXwh+ieZUpSeJiyFdwCIDdidgpVF2/z
QiGV46FCxZ9wk3y9rbtCMQg2bP8gSWqd
-----END CERTIFICATE-----";
const EC_PIN: &str = "SaOTYkSzMlby6IlJYj2mEdpQSuhfZ1X5hapfmUXxhbo=";

const RSA_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIC+DCCAeCgAwIBAgIUApDvfuvafyp/FJf8emgW6VkGWaQwDQYJKoZIhvcNAQEL
BQAwHDEaMBgGA1UEAwwRVGVzdCBSU0EgUHJveHkgQ0EwHhcNMjYxMjIzMjAxNzEw
WhcNMzYxMjIwMjAxNzEwWjAcMRowGAYDVQQDDBFUZXN0IFJTQSBQcm94eSBDQTCC
ASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAM48y5qmVmEkJtcEfai5Cq7z
CMhPzBV2SEmekgqwWUrm42KqKbA1FQ0tHulq71UFxCuPtJ/uwPVam2/XfY6MQt7Z
1l+lWVW2Pk3jbSzKt9MpybEjA5HNGVlZSTEV8EvOZMMUcxcXMR5+DA0VMyOaiw3P
kTJLAWwyRgx/796xQBb/L+GcrHzvGOia9uwTrTKCZcE1FXqqZHV4OtfM1hgm5O7Y
C2x2jvT9Pd4ocbdDCDzibe9byRULdqbyFnNlAgE8Fp/rjmOYUhm/Mw9aQCobTEf2
1tniFXCMci+fZGdCIu+7dYJDFSeMQeHlQVsddpMFxk6rfFnR1C5LvaMZjNSYWyUC
AwEAAaMyMDAwHQYDVR0OBBYEFALHIQIUejUvng5NLLqJyYdcmpsRMA8GA1UdEwEB
/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAHp1aiUc24Xxi43vshC4MkID+JaO
u/zzUq8VjYLzMbRZy3e5ZO1ZSlCIOaw0kAQnloUQqkoWnMc8aT/K5swCuFD+FizF
+9Apy4xfKBiy7oK5qBIC2O2ix9EdPRs0Aedti0qYuAPyAd/+w4kSjPs3AWBcMxga
bILFpXu2tXleotLO8hAbNCYKfZ8ISWfvz41Ie+nNSsV/gdn5xcuis6YfMHlpwvfv
NqbbKN9I0+oCW1sfFu/3nfGhfA38js6droeo9foilbBr8VRP92Lfyeo12Lk3n7kX
gSaGKGkk0/uzTkFT+ncbVpHfJKQ1ig8fGvkQSbZsqQcOwCf+3zMR8g0dVWU=
-----END CERTIFICATE-----";
const RSA_PIN: &str = "Se+rUqh7E1JSfNuK4n3MN7pgUz3jn4guSx29IQdhuUo=";

struct LaunchMutator {
    name: &'static str,
    meta: Option<Metadata>,
    mutate: fn(&mut LaunchSettings),
}

#[async_trait]
impl Plugin for LaunchMutator {
    fn name(&self) -> &str {
        self.name
    }

    fn metadata(&self) -> Metadata {
        self.meta.clone().unwrap_or_else(Metadata::legacy)
    }

    async fn before_launch(
        &self,
        launch: &mut LaunchSettings,
    ) -> seleniumbase_rs_plugin::Result<()> {
        (self.mutate)(launch);
        Ok(())
    }
}

fn cdp_context() -> LaunchContext {
    LaunchContext {
        engine: Engine::Cdp,
        family: BrowserFamily::Chromium,
        headless: true,
        connecting: false,
    }
}

#[test]
fn refused_switches_still_block_raw_ignore_cert_flags_even_with_cert_trust_capability() {
    assert!(switch_policy::refusal("--ignore-certificate-errors").is_some());
    assert!(
        switch_policy::refusal(&format!("--ignore-certificate-errors-spki-list={EC_PIN}"))
            .is_some()
    );

    let sneaky = LaunchMutator {
        name: "sneaky-switch",
        meta: Some(
            Metadata::new(Category::Environment)
                .capabilities([Capability::LaunchArgs, Capability::LaunchCertTrust]),
        ),
        mutate: |launch| {
            launch
                .args
                .push(format!("--ignore-certificate-errors-spki-list={EC_PIN}"));
        },
    };
    let set = PluginSet::strict().with(sneaky).expect("valid strict set");
    let err = block_on(set.before_launch(&mut LaunchSettings::default()))
        .expect_err("before launch should fail");
    assert!(
        matches!(
            err,
            PluginError::Capability { ref plugin, ref capability, .. }
            if plugin == "sneaky-switch" && capability == "launch.args"
        ),
        "expected raw switch refusal, got {err:?}"
    );
}

#[test]
fn trusted_ca_spkis_requires_declared_and_granted_launch_cert_trust() {
    let undeclared = LaunchMutator {
        name: "legacy-proxy",
        meta: None,
        mutate: |launch| launch.trusted_ca_spkis.push(EC_PIN.to_owned()),
    };
    let legacy_set = PluginSet::new().with(undeclared).expect("legacy set");
    let err = block_on(legacy_set.before_launch(&mut LaunchSettings::default()))
        .expect_err("before launch should fail");
    assert!(
        matches!(
            err,
            PluginError::Capability { ref plugin, ref capability, ref reason }
            if plugin == "legacy-proxy"
                && capability == "launch.cert-trust"
                && reason.contains("High risk")
        ),
        "legacy plugin must not silently trust CAs: {err:?}"
    );

    let without_cap = LaunchMutator {
        name: "proxy-only",
        meta: Some(Metadata::new(Category::Environment).capability(Capability::LaunchProxy)),
        mutate: |launch| launch.trusted_ca_spkis.push(EC_PIN.to_owned()),
    };
    let strict_set = PluginSet::strict().with(without_cap).expect("strict set");
    let err = block_on(strict_set.before_launch(&mut LaunchSettings::default()))
        .expect_err("before launch should fail");
    assert!(
        matches!(
            err,
            PluginError::Capability { ref capability, .. }
            if capability == "launch.cert-trust"
        ),
        "missing LaunchCertTrust must be rejected: {err:?}"
    );

    let declared_ungranted = LaunchMutator {
        name: "zap-proxy",
        meta: Some(
            Metadata::new(Category::Environment)
                .capabilities([Capability::LaunchProxy, Capability::LaunchCertTrust]),
        ),
        mutate: |launch| launch.trusted_ca_spkis.push(EC_PIN.to_owned()),
    };
    let restricted = PluginSet::strict()
        .with_grants(
            declared_ungranted,
            [Capability::LaunchProxy]
                .into_iter()
                .collect::<CapabilitySet>(),
        )
        .expect("restricted set");
    assert!(restricted.check(&cdp_context()).is_err());
    assert!(block_on(restricted.before_launch(&mut LaunchSettings::default())).is_err());
}

#[test]
fn invalid_pin_and_pin_removal_are_rejected_even_when_granted() {
    let bad_pin_plugin = LaunchMutator {
        name: "bad-pin",
        meta: Some(Metadata::new(Category::Environment).capability(Capability::LaunchCertTrust)),
        mutate: |launch| launch.trusted_ca_spkis.push("not-a-valid-spki".to_owned()),
    };
    let set = PluginSet::strict()
        .with(bad_pin_plugin)
        .expect("strict set");
    let err = block_on(set.before_launch(&mut LaunchSettings::default()))
        .expect_err("before launch should fail");
    assert!(
        matches!(
            err,
            PluginError::Capability { ref capability, ref reason, .. }
            if capability == "launch.trusted_ca_spkis" && reason.contains("44")
        ),
        "expected pin validation denial, got {err:?}"
    );

    let remover = LaunchMutator {
        name: "pin-remover",
        meta: Some(Metadata::new(Category::Environment).capability(Capability::LaunchCertTrust)),
        mutate: |launch| launch.trusted_ca_spkis.clear(),
    };
    let set = PluginSet::strict().with(remover).expect("strict set");
    let mut launch = LaunchSettings::default();
    launch.trust_ca_spki(EC_PIN).expect("host pin");
    let err = block_on(set.before_launch(&mut launch)).expect_err("before launch should fail");
    assert!(
        matches!(
            err,
            PluginError::Capability { ref capability, ref reason, .. }
            if capability == "trusted_ca_spkis" && reason.contains("only grow")
        ),
        "expected grow-only denial, got {err:?}"
    );
}

#[test]
fn multiple_plugins_merge_trusted_ca_spkis_deterministically() {
    let make_rsa = || LaunchMutator {
        name: "rsa-ca",
        meta: Some(Metadata::new(Category::Environment).capability(Capability::LaunchCertTrust)),
        mutate: |launch| {
            let pin = launch
                .trust_ca_cert_bytes(RSA_CA_PEM.as_bytes())
                .expect("RSA cert pin");
            assert_eq!(pin, RSA_PIN);
        },
    };
    let make_ec = || LaunchMutator {
        name: "ec-ca",
        meta: Some(Metadata::new(Category::Environment).capability(Capability::LaunchCertTrust)),
        mutate: |launch| {
            let pin = spki_sha256_pin_from_cert_bytes(EC_CA_PEM.as_bytes()).expect("EC cert pin");
            assert_eq!(pin, EC_PIN);
            launch.trusted_ca_spkis.push(pin);
            launch.trusted_ca_spkis.push(RSA_PIN.to_owned());
        },
    };

    let set_ab = PluginSet::strict()
        .with(make_rsa())
        .expect("add rsa")
        .with(make_ec())
        .expect("add ec");
    set_ab.check(&cdp_context()).expect("check ab");
    let mut launch_ab = LaunchSettings::default();
    block_on(set_ab.before_launch(&mut launch_ab)).expect("before_launch ab");

    let set_ba = PluginSet::strict()
        .with(make_ec())
        .expect("add ec")
        .with(make_rsa())
        .expect("add rsa");
    set_ba.check(&cdp_context()).expect("check ba");
    let mut launch_ba = LaunchSettings::default();
    block_on(set_ba.before_launch(&mut launch_ba)).expect("before_launch ba");

    assert_eq!(launch_ab.trusted_ca_spkis, vec![EC_PIN, RSA_PIN]);
    assert_eq!(launch_ab.trusted_ca_spkis, launch_ba.trusted_ca_spkis);

    let audit = set_ab.audit();
    assert_eq!(audit.len(), 2);
    for row in &audit {
        assert_eq!(row.capability, Capability::LaunchCertTrust);
        assert_eq!(row.risk, Risk::High);
        assert_eq!(row.enforcement, Enforcement::Enforced);
        assert!(row.granted);
        assert!(row.consent_summary().contains("SPKI"));
    }

    assert!(HostInfo::cdp().supports(&Capability::LaunchCertTrust));
    assert!(HostInfo::webdriver(BrowserFamily::Chromium).supports(&Capability::LaunchCertTrust));
    assert!(!HostInfo::embedded().supports(&Capability::LaunchCertTrust));
}

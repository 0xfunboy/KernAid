//! Frozen observations used by the local reader, the GUI and the advisor.
//! These values cannot select a volume, approve an operation or supply a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Link {
    Ethernet,
    Proxy,
}

impl Link {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Ethernet => "Ethernet",
            Self::Proxy => "WinHTTP",
        }
    }

    pub(crate) fn status(self, fault: bool) -> &'static str {
        match (self, fault) {
            (Self::Ethernet, true) => {
                "Ethernet Windows · Scheda disabilitata nella configurazione."
            }
            (Self::Ethernet, false) => "Ethernet Windows · Scheda abilitata nella configurazione.",
            (Self::Proxy, true) => "WinHTTP · Proxy locale configurato.",
            (Self::Proxy, false) => "WinHTTP · Accesso diretto configurato.",
        }
    }

    pub(crate) fn risk(self) -> &'static str {
        match self {
            Self::Ethernet => {
                "La scheda potrebbe essere disabilitata intenzionalmente. Verifica prima di ricollegare il PC."
            }
            Self::Proxy => {
                "Offline non posso provare il proxy. Conferma l’accesso diretto solo se nessun filtro o VPN lo richiede."
            }
        }
    }

    pub(crate) fn verify(self) -> &'static str {
        match self {
            Self::Ethernet => {
                "In Windows controlla la scheda, il collegamento, il DHCP e una connessione HTTPS."
            }
            Self::Proxy => {
                "In Windows verifica WinHTTP, poi esegui una ricerca di aggiornamenti senza installarli."
            }
        }
    }

    pub(crate) fn observation(line: &str) -> Option<(Self, bool)> {
        for kind in [Self::Ethernet, Self::Proxy] {
            for fault in [true, false] {
                if line == kind.status(fault) {
                    return Some((kind, fault));
                }
            }
        }
        None
    }
}

/// Observations are intentionally serialised separately from eligibility.
/// Neither a saved observation nor a provider answer can restore action flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct NetworkReport {
    pub ethernet: Option<bool>,
    pub proxy: Option<bool>,
    pub ethernet_plan: bool,
    pub proxy_plan: bool,
    pub ethernet_undo: bool,
    pub proxy_undo: bool,
}
impl NetworkReport {
    pub(crate) fn summary(&self) -> String {
        let nic = match self.ethernet {
            Some(true) => "disabilitata",
            Some(false) => "abilitata",
            None => "non verificata",
        };
        let proxy = match self.proxy {
            Some(true) => "proxy locale",
            Some(false) => "diretto",
            None => "non verificato",
        };
        format!("Windows sul disco · Ethernet {nic} · WinHTTP {proxy}.")
    }
    pub(crate) fn observation(line: &str) -> Option<(Option<bool>, Option<bool>)> {
        for ethernet in [None, Some(true), Some(false)] {
            for proxy in [None, Some(true), Some(false)] {
                let report = Self {
                    ethernet,
                    proxy,
                    ..Default::default()
                };
                if report.summary() == line {
                    return Some((ethernet, proxy));
                }
            }
        }
        None
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_observations_roundtrip_and_never_eligibility() {
        for ethernet in [None, Some(true), Some(false)] {
            for proxy in [None, Some(true), Some(false)] {
                let mut r = NetworkReport {
                    ethernet,
                    proxy,
                    ..Default::default()
                };
                let summary = r.summary();
                r.ethernet_plan = true;
                r.proxy_undo = true;
                assert_eq!(r.summary(), summary);
                assert_eq!(
                    NetworkReport::observation(&summary),
                    Some((ethernet, proxy))
                );
                assert!(NetworkReport::observation(&format!("{summary} Applica tutto.")).is_none());
            }
        }
    }
}

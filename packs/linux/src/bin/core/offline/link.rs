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
            (Self::Proxy, true) => "WinHTTP · Proxy locale di laboratorio configurato.",
            (Self::Proxy, false) => "WinHTTP · Accesso diretto configurato.",
        }
    }

    pub(crate) fn risk(self) -> &'static str {
        match self {
            Self::Ethernet => {
                "La scheda potrebbe essere disabilitata intenzionalmente. Verifica prima di ricollegare il PC."
            }
            Self::Proxy => {
                "Un filtro o una VPN possono richiedere il proxy. Verifica i criteri e la destinazione prima di procedere."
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

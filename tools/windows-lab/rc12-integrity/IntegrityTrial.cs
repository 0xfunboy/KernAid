// Compatibility entry point for the RC12 controller only.
#if KERNAID_INTEGRITY_TRIAL
namespace KernAid.Maintenance
{
    public static class IntegrityTrial
    {
        public static string Diagnose(string action,string caseId){return IntegritySession.Diagnose(action,caseId);}
#if KERNAID_INTEGRITY_LAB
        public static string Service(string packet,string signature){return IntegritySession.Service(packet,signature);}
#endif
    }
}
#endif

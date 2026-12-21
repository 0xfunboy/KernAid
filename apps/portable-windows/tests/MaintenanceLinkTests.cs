using System;
using System.IO;

namespace KernAid.Portable
{
    // Test only the gate used before prompting Windows. Never call Open or
    // load either product binary as code.
    internal static class MaintenanceLinkTests
    {
        public static int Main(string[] args)
        {
            if(args.Length!=2 || !MaintenanceLink.Included)return 2;
            using(var file=File.OpenRead(args[0])) {
                try { MaintenanceLink.Verify(args[0],file); }
                catch(InvalidDataException) { return args[1]=="reject"?0:3; }
                return args[1]=="accept"?0:4;
            }
        }
    }
}

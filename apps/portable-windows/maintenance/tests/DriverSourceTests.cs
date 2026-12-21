using System;
using System.Collections.Generic;

namespace KernAid.Maintenance
{
    // All operations including the online refresh and downloader use doubles.
    internal static class DriverSourceTests
    {
        private sealed class Update
        {
            public object Identity { get; set; }
            public int Type { get; set; }
            public bool IsInstalled { get; set; }
            public bool IsHidden { get; set; }
            public bool EulaAccepted { get; set; }
            public object BundledUpdates { get; set; }
            public string Title { get; set; }
            public string DriverHardwareID { get; set; }
            public string DriverClass { get; set; }
            public string DriverManufacturer { get; set; }
            public string DriverModel { get; set; }

            public Update()
            {
                Identity = new { UpdateID = Guid.NewGuid().ToString(), RevisionNumber = 3 };
                Type = 2; EulaAccepted = true; BundledUpdates = new { Count = 0 };
                Title = "Audio"; DriverClass = "Sound"; DriverHardwareID = @"USB\VID_1234&PID_5678";
                DriverManufacturer = "Acme"; DriverModel = "Speaker";
            }
        }

        private sealed class Collection
        {
            public Update Only;
            public int Count { get { return Only == null ? 0 : 1; } }
            public int Add(Update update) { if (Only != null) throw new Exception(); Only = update; return 0; }
        }

        private sealed class Result
        {
            public int ResultCode { get; set; }
            public int HResult { get; set; }
            public Result Item;
            public Result GetUpdateResult(int index) { if (index != 0) throw new Exception(); return Item; }
        }

        private sealed class Downloader
        {
            public Collection Updates { get; set; }
            public Result Report = new Result { ResultCode = 2, Item = new Result { ResultCode = 2 } };
            public int Calls;
            public Result Download() { Calls++; return Report; }
        }

        private sealed class Session
        {
            public bool CanAutomaticallyUpgradeService { get; set; }
            public bool Online { get; set; }
            public int Code = 2;
            public List<Update> Rows = new List<Update>();
            public List<int> Warnings = new List<int>();
            public Downloader Worker = new Downloader();
            public Session CreateUpdateSearcher() { CanAutomaticallyUpgradeService = true; Online = true; return this; }
            public Downloader CreateUpdateDownloader() { return Worker; }
            public object Search(string filter)
            {
                Check(!CanAutomaticallyUpgradeService && filter == "Type='Driver' AND IsInstalled=0 AND IsHidden=0");
                return new { ResultCode = Code, Updates = Rows, Warnings = Warnings };
            }
        }

        private static void Check(bool success)
        {
            if (!success) throw new Exception("DriverSource test failed.");
        }

        private static void Rejected(Action operation)
        {
            try { operation(); }
            catch (InvalidOperationException) { return; }
            throw new Exception("DriverSource unexpectedly accepted the operation.");
        }

        public static void Run()
        {
            var session = new Session();
            var row = new Update();
            session.Rows.Add(row);
            foreach (string forbidden in new[] { "Firmware", "OtherHardware", "HIDClass", "Mouse", "Keyboard",
                "DiskDrive", "System", "Biometric", "SecurityDevices", "Unknown" })
                session.Rows.Add(new Update { DriverClass = forbidden });
            session.Rows.Add(new Update { Type = 1 });
            session.Rows.Add(new Update { IsInstalled = true });
            session.Rows.Add(new Update { IsHidden = true });
            session.Rows.Add(new Update { EulaAccepted = false });
            session.Rows.Add(new Update { BundledUpdates = new { Count = 1 } });
            session.Rows.Add(new Update { DriverClass = "Display", Title = "GPU Firmware" });
            session.Rows.Add(new Update { DriverHardwareID = @"UEFI\RES_1234" });
            session.Rows.Add(new Update { DriverModel = "bad\u202Evalue" });
            var cached = DriverSource.Query(session, false, null, null);
            Check(!session.Online && cached.Count == 1 && session.Worker.Calls == 0);
            DriverSource pin = cached[0];
            Action<object> choose = update => DriverSource.Fetch(session, new Collection(), update, pin);
            Action refresh = () => DriverSource.Query(session, true, pin, choose);
            Rejected(() => DriverSource.Query(session, false, pin, choose));
            session.Rows.Add(new Update { DriverClass = "Monitor" });
            session.Rows.Reverse();
            refresh();
            Check(session.Online && session.Worker.Calls == 1 && session.Worker.Updates.Only == row);
            foreach (var field in typeof(DriverSource).GetFields())
            {
                object before = field.GetValue(pin);
                object replacement = field.FieldType == typeof(int) ? (object)4 :
                    field.Name == "Id" ? Guid.NewGuid().ToString() : field.Name == "Category" ? "Net" : "Changed";
                field.SetValue(pin, replacement);
                Rejected(refresh);
                field.SetValue(pin, before);
            }
            row.EulaAccepted = false;
            Rejected(refresh);
            row.EulaAccepted = true;
            session.Rows.Add(new Update { Identity = row.Identity });
            Rejected(refresh);
            session.Rows[session.Rows.Count - 1].IsHidden = true;
            Rejected(refresh);
            session.Rows.RemoveAt(session.Rows.Count - 1);
            session.Code = 3;
            Rejected(refresh);
            session.Code = 2;
            session.Warnings.Add(1);
            Rejected(refresh);
            session.Warnings.Clear();
            Check(session.Worker.Calls == 1);
            session.Worker.Report.ResultCode = 3;
            Rejected(refresh);
            session.Worker.Report.ResultCode = 2;
            session.Worker.Report.Item.HResult = -1;
            Rejected(refresh);
            Rejected(() => DriverSource.CheckDestination("Candidate"));
            Rejected(() => DriverSource.CheckDestination(@"\\server\share\" + Guid.NewGuid().ToString("N") + @"\Candidate"));
        }
    }
}

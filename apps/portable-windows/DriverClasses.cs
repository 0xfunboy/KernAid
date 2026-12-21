using System;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace KernAid.Portable
{
    // Closed families shared by PnP, the signed driver inventory and WUA.
    // Never use a title, vendor, model or hardware ID to infer membership.
    internal sealed class DriverClasses
    {
        private static readonly string[] Names = {
            "display", "monitor", "network", "media", "bluetooth", "printer",
            "camera", "storage", "usb", "keyboard", "mouse", "other"
        };
        private readonly int[] counts = new int[Names.Length];

        private static string Family(string raw)
        {
            switch ((raw ?? "").Trim().ToUpperInvariant())
            {
                case "DISPLAY": return "display";
                case "MONITOR": return "monitor";
                case "NET": return "network";
                case "MEDIA": case "AUDIOENDPOINT": return "media";
                case "BLUETOOTH": return "bluetooth";
                case "PRINTER": case "PRINTQUEUE": return "printer";
                case "CAMERA": return "camera";
                case "DISKDRIVE": case "HDC": case "SCSIADAPTER": return "storage";
                case "USB": case "USBDEVICE": return "usb";
                case "KEYBOARD": return "keyboard";
                case "MOUSE": return "mouse";
                default: return "other";
            }
        }

        public static string Label(string scope)
        {
            switch (scope)
            {
                case "display": return "schede video";
                case "monitor": return "monitor";
                case "network": return "schede di rete";
                case "media": return "audio e multimedia";
                case "bluetooth": return "Bluetooth";
                case "printer": return "stampa";
                case "camera": return "fotocamere";
                case "storage": return "dischi e controller";
                case "usb": return "USB";
                case "keyboard": return "tastiere";
                case "mouse": return "mouse e dispositivi di puntamento";
                default: return "altre classi o classe non disponibile";
            }
        }

        public static string Scope(string userQuestion)
        {
            string scope = "";
            string q = (userQuestion ?? "").ToLowerInvariant();
            // Ambiguous requests need clarification, especially combined devices.
            foreach (string rule in new[] {
                @"display sched[ae] (?:video|grafic(?:a|he))|grafica|gpu|geforce|radeon|rtx|gtx|driver video",
                @"monitor monitor", @"network rete|wi[\s‐‑-]?fi|ethernet|wlan|lan",
                @"media audio|microfono|altoparlanti|cuffi[ae]", @"bluetooth bluetooth",
                @"printer stampant[ei]|stampa", @"camera webcam|fotocamera|videocamera",
                @"storage nvme|sata|ssd|raid|scsi|disco|dischi", @"usb usb",
                @"keyboard tastier[ae]", @"mouse mouse|touchpad|trackpad"
            })
            {
                int split = rule.IndexOf(' ');
                if (!Regex.IsMatch(q, @"\b(?:" + rule.Substring(split + 1) + @")\b")) continue;
                if (scope.Length != 0) return "";
                scope = rule.Substring(0, split);
            }
            return scope;
        }

        public void Add(string raw)
        {
            counts[Array.IndexOf(Names, Family(raw))]++;
        }

        public string Facts(string prefix)
        {
            if (prefix != "class" && prefix != "fault" && prefix != "missing")
                throw new ArgumentException("Invalid aggregate type", "prefix");
            var facts = new StringBuilder();
            for (int i = 0; i < Names.Length; i++)
                facts.Append(' ').Append(prefix).Append('_').Append(Names[i]).Append('=')
                    .Append(counts[i].ToString(CultureInfo.InvariantCulture));
            return facts.ToString();
        }

        public string Overview()
        {
            var text = new StringBuilder();
            for (int i = 0; i < Names.Length; i++)
                if (counts[i] > 0) text.Append(text.Length == 0 ? "Per classe  " : "  ·  ")
                    .Append(Label(Names[i])).Append(' ').Append(counts[i]);
            return text.ToString();
        }
    }
}

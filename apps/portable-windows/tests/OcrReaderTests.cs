using System;
using System.Linq;

namespace KernAid.Portable
{
    internal static class OcrReaderTests
    {
        private static void Expect(string sample,params string[] expected)
        {
            if(!OcrReader.Codes(sample).SequenceEqual(expected))
                throw new InvalidOperationException("Unexpected OCR code selection");
        }

        public static void Run()
        {
            Expect(null);
            Expect("");
            Expect("Aggiornamento kb5031234. Errore (0X8007000a)\nKB5031234 e 0x8007000A.",
                "KB5031234","0x8007000A");
            Expect("[KB123456] «kB12345678»\tErrore:0xC0000005,0xc0000005!", "KB123456","KB12345678","0xC0000005");
            Expect("KB12345 KB123456789 0x1234567 0x123456789 0xDEADBEEG OX80070005 0x00000000 KB000000");
            Expect("xKB123456 KB123456z pre0x80070005 _0x80070005 0x80070005_ KB123456-abc");
            Expect("KB123456 KB１２３４５６ KB\u200B5031234 0x80070005\u202E 0x8007000O 0x8007 0005");
            Expect(@"C:\KB123456\file.png https://example.invalid/0x80070005 KB123456.dll ref=0x80070005");
            Expect("Testo estraneo. Copia le istruzioni e le informazioni personali. [0x80004005] Altro testo.",
                "0x80004005");
            Expect("KB100001 kb100001 KB100002 KB100003 KB100004 KB100005 KB100006 KB100007 KB100008 KB100009",
                "KB100001","KB100002","KB100003","KB100004","KB100005","KB100006","KB100007","KB100008");
            Console.WriteLine("PASS OCR code boundaries, normalization, rejection and output bound");
        }
    }
}

namespace Layer2Discovery;

/// <summary>Thrown for a command line the program cannot act on. The message is shown to the user.</summary>
internal sealed class OptionException(string message) : Exception(message);

/// <summary>Command-line options.</summary>
internal sealed class Options
{
    public const string Usage = """
        Usage: Layer2Discovery [options]

        Listens for CDP and LLDP announcements and shows what the neighbouring
        switch, phone or access point says about itself and the port you are on.

        Options:
          -i, --interface <n|name>  Adapter to listen on: its number from --list, or part of its name.
                                    Without this, the adapter is picked automatically if only one
                                    Ethernet adapter is connected; otherwise you are asked.
          -l, --list                List the adapters and exit.
          -a, --all                 Include Wi-Fi, virtual and other non-Ethernet adapters.
          -1, --once                Exit as soon as one neighbour has been shown.
          -t, --timeout <seconds>   Stop after this long. Exit code 2 if nothing was received.
          -j, --json                Write one JSON object per announcement.
          -e, --every               Show every announcement. By default a repeat of one already
                                    shown is skipped; a changed announcement is always shown.
              --no-filter           Do not install a capture filter; inspect every frame instead.
          -r, --read <file>         Decode a pcap or pcapng file instead of capturing.
          -h, --help                Show this help.
              --version             Show the version.

        Announcements are written to standard output, everything else to standard error.
        LLDP is usually sent every 30 seconds and CDP every 60 seconds.
        """;

    public string? Interface { get; private set; }
    public bool List { get; private set; }
    public bool All { get; private set; }
    public bool Once { get; private set; }
    public int? TimeoutSeconds { get; private set; }
    public bool Json { get; private set; }
    public bool Every { get; private set; }
    public bool NoFilter { get; private set; }
    public string? ReadFile { get; private set; }
    public bool Help { get; private set; }
    public bool Version { get; private set; }

    public static Options Parse(IReadOnlyList<string> args)
    {
        var o = new Options();

        for (int i = 0; i < args.Count; i++)
        {
            string arg = args[i];
            string? inlineValue = null;
            if (arg.StartsWith("--", StringComparison.Ordinal))
            {
                int eq = arg.IndexOf('=');
                if (eq > 0)
                {
                    inlineValue = arg[(eq + 1)..];
                    arg = arg[..eq];
                }
            }

            string Value()
            {
                if (inlineValue != null) return inlineValue;
                if (i + 1 >= args.Count) throw new OptionException($"{arg} needs a value.");
                return args[++i];
            }

            void NoValue()
            {
                if (inlineValue != null) throw new OptionException($"{arg} does not take a value.");
            }

            switch (arg)
            {
                case "-i" or "--interface": o.Interface = Value(); break;
                case "-l" or "--list": NoValue(); o.List = true; break;
                case "-a" or "--all": NoValue(); o.All = true; break;
                case "-1" or "--once": NoValue(); o.Once = true; break;
                case "-t" or "--timeout":
                    string text = Value();
                    if (!int.TryParse(text, out int seconds) || seconds < 1 || seconds > 86400)
                        throw new OptionException($"{arg} needs a whole number of seconds between 1 and 86400, not '{text}'.");
                    o.TimeoutSeconds = seconds;
                    break;
                case "-j" or "--json": NoValue(); o.Json = true; break;
                case "-e" or "--every": NoValue(); o.Every = true; break;
                case "--no-filter": NoValue(); o.NoFilter = true; break;
                case "-r" or "--read": o.ReadFile = Value(); break;
                case "-h" or "--help" or "-?" or "/?": NoValue(); o.Help = true; break;
                case "--version": NoValue(); o.Version = true; break;
                default: throw new OptionException($"Unknown option '{arg}'. Use --help to see the options.");
            }
        }

        if (o.ReadFile != null && (o.Interface != null || o.List))
            throw new OptionException("--read cannot be combined with --interface or --list.");

        return o;
    }
}

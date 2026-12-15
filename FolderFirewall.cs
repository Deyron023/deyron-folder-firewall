using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Collections.Generic;
using System.Drawing;
using System.Windows.Forms;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.CSharp.RuntimeBinder;

[assembly: System.Reflection.AssemblyTitle("Deyron Folder Firewall OSS")]
[assembly: System.Reflection.AssemblyDescription("Scoped Windows Firewall rule manager")]
[assembly: System.Reflection.AssemblyProduct("Deyron Folder Firewall OSS")]
[assembly: System.Reflection.AssemblyCopyright("Copyright (c) 2026 Deyron")]
[assembly: System.Reflection.AssemblyVersion("1.0.0.0")]
[assembly: System.Reflection.AssemblyFileVersion("1.0.0.0")]

namespace Deyron.FolderFirewall {
    sealed class Rule {
        public string Name, App, Group, Marker;
        public int Direction, Action, Profiles, Protocol;
        public bool Enabled;
    }
    interface IStore {
        List<Rule> Read();
        void Add(Rule r);
        void Remove(string name);
    }
    sealed class WindowsStore : IStore {
        static dynamic NewCom(string name) {
            Type t = Type.GetTypeFromProgID(name, true);
            return Activator.CreateInstance(t);
        }
        public List<Rule> Read() {
            dynamic policy = NewCom("HNetCfg.FwPolicy2");
            var list = new List<Rule>();
            foreach (dynamic item in policy.Rules) {
                string name = item.Name;
                string group = item.Grouping;
                if (group == Engine.Group || (name ?? "").StartsWith(Engine.Prefix, StringComparison.OrdinalIgnoreCase)) {
                    list.Add(new Rule {
                        Name = name, Group = group, Marker = item.Description, App = item.ApplicationName,
                        Direction = item.Direction, Action = item.Action, Enabled = item.Enabled,
                        Profiles = item.Profiles, Protocol = item.Protocol
                    });
                }
            }
            return list;
        }
        public void Add(Rule r) {
            dynamic obj = NewCom("HNetCfg.FWRule");
            obj.Name = r.Name;
            obj.Grouping = r.Group;
            obj.Description = r.Marker;
            obj.ApplicationName = r.App;
            obj.Protocol = r.Protocol;
            obj.Direction = r.Direction;
            obj.Action = r.Action;
            obj.Profiles = r.Profiles;
            obj.Enabled = r.Enabled;
            dynamic policy = NewCom("HNetCfg.FwPolicy2");
            policy.Rules.Add(obj);
        }
        public void Remove(string name) {
            dynamic policy = NewCom("HNetCfg.FwPolicy2");
            policy.Rules.Remove(name);
        }
    }
    sealed class Scan {
        public string Folder;
        public string[] Files;
        public int Skipped;
    }
    static class Engine {
        internal const string Group = "Deyron Folder Firewall OSS";
        internal const string Prefix = "Deyron.FolderFirewall.OSS.v1.";
        static readonly StringComparer Paths = StringComparer.OrdinalIgnoreCase;
        static string Hash(string s) {
            using (var h = SHA256.Create()) {
                return BitConverter.ToString(h.ComputeHash(Encoding.UTF8.GetBytes(s.ToUpperInvariant()))).Replace("-", "");
            }
        }
        internal static string Folder(string value) {
            string v = (value ?? "").Trim().Trim('"');
            if (v.Length < 3 || v[1] != ':' || v[2] != '\\' || !char.IsLetter(v[0]) ||
                v.IndexOfAny(new[] {'%', '*', '?', '\0'}) != -1) {
                throw new IOException("Indique un chemin absolu sur un lecteur local.");
            }
            string full = Path.GetFullPath(v).TrimEnd('\\');
            if (full.Length <= 2 || full.IndexOf(':', 2) != -1 || full.Split('\\').Skip(1).Any(x => x.EndsWith(".") || x.EndsWith(" "))) {
                throw new IOException("Choisis un dossier précis plutôt qu'un lecteur entier.");
            }
            return full;
        }
        static bool Under(string file, string owner) {
            return file.StartsWith(owner + "\\", StringComparison.OrdinalIgnoreCase);
        }
        static string[] Reserved() {
            var a = new List<string>();
            string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (windows.Length > 0) a.Add(windows);
            foreach (var kind in new[] { Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86, Environment.SpecialFolder.CommonApplicationData }) {
                string p = Environment.GetFolderPath(kind);
                if (p.Length > 0) a.Add(Path.Combine(p, "Microsoft", "Windows Defender"));
                if (p.Length > 0) a.Add(Path.Combine(p, "Windows Defender"));
                if (p.Length > 0) a.Add(Path.Combine(p, "Windows Defender Advanced Threat Protection"));
            }
            return a.ToArray();
        }
        static bool Protected(string s, string[] bases) {
            return bases.Any(p => Paths.Equals(s,p) || Under(s,p));
        }
        internal static Scan Discover(string value, bool recurse) {
            string folder = Folder(value);
            string[] bases = Reserved();
            if (Protected(folder,bases)) throw new IOException("Dossier système ou de sécurité exclu.");
            var drive = new DriveInfo(Path.GetPathRoot(folder));
            if (drive.DriveType != DriveType.Fixed && drive.DriveType != DriveType.Removable) {
                throw new IOException("Les lecteurs réseau et les chemins distants ne sont pas pris en charge.");
            }
            var root = new DirectoryInfo(folder);
            for (var d = root; d != null; d = d.Parent) {
                if ((d.Attributes & FileAttributes.ReparsePoint) != 0)
                    throw new IOException("Un lien ou une jonction se trouve dans ce chemin.");
            }
            var pending = new Stack<DirectoryInfo>();
            pending.Push(root);
            int skipped = 0, examined = 0;
            var files = new List<string>();
            while (pending.Count > 0) {
                var current = pending.Pop();
                if ((current.Attributes & FileAttributes.ReparsePoint) != 0 || Protected(current.FullName,bases)) { skipped++; continue; }
                foreach (var entry in current.EnumerateFileSystemInfos()) {
                    if (++examined > 30000) throw new IOException("Dossier trop vaste. Choisis un sous-dossier.");
                    string p = entry.FullName;
                    if ((entry.Attributes & FileAttributes.ReparsePoint) != 0 || Protected(p,bases)) { skipped++; continue; }
                    if ((entry.Attributes & FileAttributes.Directory) != 0) {
                        if (recurse) pending.Push(new DirectoryInfo(p));
                    } else if (p.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) {
                        if (p.IndexOfAny(new[] {'%', '*', '?'}) != -1) { skipped++; continue; }
                        files.Add(p);
                        if (files.Count > 500) throw new IOException("Plus de 500 exécutables. Choisis un dossier plus précis.");
                    }
                }
            }
            return new Scan { Folder = folder, Files = files.Distinct(Paths).OrderBy(x => x, Paths).ToArray(), Skipped=skipped };
        }
        internal static string FolderKey(string folder) { return Hash(folder).Substring(0,32); }
        internal static Rule Spec(string folder, string app, int direction) {
            string id = FolderKey(folder);
            string hash = Hash(app).Substring(0,32);
            return new Rule {
                Name = Prefix + id + "." + hash + "." + direction, Marker = Prefix + id, Group = Group,
                App = app, Direction = direction, Action = 0, Enabled = true, Profiles = 7, Protocol = 256
            };
        }
        static bool Own(Rule r, string folder) {
            if (r.Group != Group || r.Marker != Prefix + FolderKey(folder) || r.App == null ||
                (r.Direction != 1 && r.Direction != 2) || !Under(r.App,folder) ||
                !r.App.EndsWith(".exe",StringComparison.OrdinalIgnoreCase)) return false;
            Rule expected = Spec(folder, r.App, r.Direction);
            return r.Name == expected.Name;
        }
        static bool Match(Rule r, Rule expected, string folder) {
            return Own(r, folder) && Paths.Equals(r.App,expected.App) && r.Direction == expected.Direction &&
                r.Action == expected.Action && r.Enabled && r.Profiles == expected.Profiles && r.Protocol == expected.Protocol;
        }
        internal static int Apply(IStore store, Scan scan) {
            if (scan.Files.Length == 0) throw new InvalidOperationException("Aucun exécutable à bloquer.");
            var plan = scan.Files.SelectMany(p => new[] { Spec(scan.Folder,p,1), Spec(scan.Folder,p,2) }).ToArray();
            var existing = store.Read().ToLookup(x => x.Name, Paths);
            var needed = new List<Rule>();
            foreach (Rule rule in plan) {
                Rule[] same = existing[rule.Name].ToArray();
                if (same.Length == 0) needed.Add(rule);
                else if (same.Length != 1 || !Match(same[0],rule,scan.Folder))
                    throw new InvalidOperationException("Une règle existante ne correspond pas au plan. Aucun changement appliqué.");
            }
            var created = new List<Rule>();
            try {
                foreach (Rule rule in needed) {
                    store.Add(rule);
                    created.Add(rule);
                }
                existing = store.Read().ToLookup(x => x.Name,Paths);
                foreach (Rule rule in plan) {
                    Rule[] same = existing[rule.Name].ToArray();
                    if (same.Length != 1 || !Match(same[0], rule, scan.Folder))
                        throw new InvalidOperationException("Une règle n'a pas été confirmée dans la stratégie locale.");
                }
            } catch (Exception e) {
                int errors = 0;
                foreach (Rule r in created.AsEnumerable().Reverse()) {
                    try {
                        var rows = store.Read().Where(x => Paths.Equals(x.Name,r.Name)).ToArray();
                        if (rows.Length == 0) continue;
                        if (rows.Length != 1 || !Match(rows[0],r,scan.Folder)) { errors++; continue; }
                        store.Remove(r.Name);
                    } catch { errors++; }
                }
                if (errors > 0) throw new InvalidOperationException("Retour incomplet. Vérifie les règles, puis relance « Retirer nos règles ».",e);
                throw;
            }
            return created.Count;
        }
        internal static int Undo(IStore store, string folder) {
            var all = store.Read().ToLookup(x => x.Name,Paths);
            var names = all.SelectMany(g => g).Where(r => Own(r,folder)).Select(r => r.Name).Distinct(Paths).ToArray();
            foreach (string name in names) {
                if (all[name].Count() != 1)
                    throw new InvalidOperationException("Des règles homonymes existent. Aucun retrait effectué.");
            }
            int removed = 0;
            foreach (string name in names) {
                var current = store.Read().Where(x => Paths.Equals(x.Name,name)).ToArray();
                if (current.Length != 1 || !Own(current[0],folder))
                    throw new InvalidOperationException("La liste des règles a changé. Arrêt après " + removed + " retrait(s).");
                store.Remove(name);
                removed++;
            }
            if (store.Read().Any(x => Own(x,folder)))
                throw new InvalidOperationException("Toutes les règles n'ont pas pu être retirées.");
            return removed;
        }
    }
    sealed class Window : Form {
        readonly TextBox folder = new TextBox();
        readonly CheckBox recurse = new CheckBox();
        readonly ListBox listing = new ListBox();
        readonly Label status = new Label();
        readonly Button apply = new Button();
        Scan preview;
        IStore store;
        bool admin;
        Color red=Color.FromArgb(232,75,88), text=Color.FromArgb(243,239,241), tile=Color.FromArgb(35,34,41);
        Button ButtonFor(string caption, EventHandler f) {
            var b = new Button { AutoSize=true, MinimumSize=new Size(110,36), Text=caption, FlatStyle=FlatStyle.Flat, BackColor=tile, ForeColor=text };
            b.FlatAppearance.BorderColor = red;
            b.Click+=f;
            return b;
        }
        internal Window(IStore s, bool isAdmin) {
            store=s; admin=isAdmin;
            Text="Deyron · Folder Firewall"; StartPosition=FormStartPosition.CenterScreen;
            Size=new Size(920,660); MinimumSize=new Size(670,570);
            BackColor=Color.FromArgb(18,18,23); ForeColor=text; Font=new Font("Segoe UI",10);
            var layout = new TableLayoutPanel { Dock=DockStyle.Fill, Padding=new Padding(20), ColumnCount=1, RowCount=7 };
            layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
            for(int i=0;i<7;i++) layout.RowStyles.Add(new RowStyle(i==4 ? SizeType.Percent : SizeType.AutoSize,100));
            Controls.Add(layout);
            layout.Controls.Add(new Label { Text="DEYRON  /  FOLDER FIREWALL", AutoSize=true, Font=new Font("Segoe UI",21,FontStyle.Bold), ForeColor=red },0,0);
            layout.Controls.Add(new Label { Text="Bloque en entrée et en sortie les .exe trouvés. Relance le scan si le dossier change.", AutoSize=true, Margin=new Padding(0,4,0,14) },0,1);
            var picker = new TableLayoutPanel { Dock=DockStyle.Fill, AutoSize=true, ColumnCount=2 };
            picker.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100)); picker.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            folder.Dock=DockStyle.Fill; folder.BackColor=tile; folder.ForeColor=text; folder.AccessibleName="Dossier local à examiner";
            picker.Controls.Add(folder,0,0); picker.Controls.Add(ButtonFor("Parcourir…",Pick),1,0); layout.Controls.Add(picker,0,2);
            var tools=new FlowLayoutPanel { Dock=DockStyle.Fill, AutoSize=true, WrapContents=true };
            recurse.Text="Inclure les sous-dossiers"; recurse.Checked=true; recurse.AutoSize=true;
            recurse.Margin=new Padding(0,10,14,0); tools.Controls.Add(recurse); tools.Controls.Add(ButtonFor("Analyser / actualiser",Analyze));
            layout.Controls.Add(tools,0,3);
            listing.Dock=DockStyle.Fill; listing.HorizontalScrollbar=true; listing.BackColor=tile; listing.ForeColor=text; listing.AccessibleName="Chemins exécutables de l'aperçu";
            layout.Controls.Add(listing,0,4);
            var footer = new FlowLayoutPanel { AutoSize=true, Dock=DockStyle.Fill, WrapContents=true };
            apply.Text="Bloquer l'aperçu…"; apply.AutoSize=true; apply.MinimumSize=new Size(155,36); apply.Enabled=false;
            apply.BackColor=red; apply.ForeColor=Color.Black; apply.FlatStyle=FlatStyle.Flat; apply.Click+=Apply;
            footer.Controls.Add(apply); footer.Controls.Add(ButtonFor("Retirer nos règles…",Undo));
            if(!admin) footer.Controls.Add(ButtonFor("Mode administrateur…",Elevate));
            layout.Controls.Add(footer,0,5);
            status.Text = admin ? "Prêt. Choisis un dossier." : "Aperçu sans privilèges. Le mode administrateur est requis pour modifier les règles.";
            status.AutoSize=true; status.Dock=DockStyle.Fill; status.MaximumSize=new Size(605,0); layout.Controls.Add(status,0,6);
            folder.TextChanged+=delegate{InvalidatePreview();}; recurse.CheckedChanged+=delegate{InvalidatePreview();};
        }
        void InvalidatePreview(){ if(preview != null) status.Text="Aperçu à recalculer."; preview=null; listing.Items.Clear(); apply.Enabled=false; }
        void Pick(object sender,EventArgs e) {
            using(var picker=new FolderBrowserDialog { ShowNewFolderButton=false, Description="Choisis le dossier contenant les applications." }) {
                if(picker.ShowDialog(this)==DialogResult.OK) folder.Text=picker.SelectedPath;
            }
        }
        void Analyze(object sender,EventArgs e) {
            InvalidatePreview();
            try {
                UseWaitCursor=true;
                preview=Engine.Discover(folder.Text,recurse.Checked);
                listing.Items.AddRange(preview.Files);
                apply.Enabled=admin && preview.Files.Length>0;
                status.Text=preview.Files.Length+" exécutable(s) · "+preview.Skipped+" élément(s) ignoré(s)."+
                    (admin ? "" : " Mode administrateur requis pour appliquer.");
            } catch(Exception ex) { Fail(ex); }
            finally { UseWaitCursor=false; }
        }
        bool Confirm(string message) {
            return MessageBox.Show(this,message,Text,MessageBoxButtons.YesNo,MessageBoxIcon.Question,MessageBoxDefaultButton.Button2)==DialogResult.Yes;
        }
        void Apply(object sender,EventArgs e) {
            if(!admin || preview==null) return;
            try {
                Scan now=Engine.Discover(folder.Text,recurse.Checked);
                if(!now.Files.SequenceEqual(preview.Files,StringComparer.OrdinalIgnoreCase)) {
                    InvalidatePreview(); throw new IOException("Le dossier a changé. Recalcule l'aperçu.");
                }
                if(!Confirm("Créer jusqu'à "+now.Files.Length*2+" règles locales pour les chemins affichés ?\nCela peut aussi couper l'accès au réseau local pour ces applications.")) return;
                UseWaitCursor=true;
                Scan after=Engine.Discover(folder.Text,recurse.Checked);
                if(!after.Files.SequenceEqual(now.Files,StringComparer.OrdinalIgnoreCase)) {
                    InvalidatePreview(); throw new IOException("Le dossier a changé. Recalcule l'aperçu.");
                }
                status.Text=Engine.Apply(store,after)+" règle(s) ajoutée(s). Stratégie locale vérifiée, trafic non testé.";
            } catch(Exception ex) { Fail(ex); }
            finally { UseWaitCursor=false; }
        }
        void Undo(object sender,EventArgs e) {
            if(!admin) { status.Text="Ouvre le mode administrateur pour retirer les règles."; return; }
            try {
                var path=Engine.Folder(folder.Text);
                if(!Confirm("Retirer uniquement les règles de cette application associées à ce dossier ?\n\n"+path)) return;
                UseWaitCursor=true;
                status.Text=Engine.Undo(store,path)+" règle(s) retirée(s). Les autres règles sont conservées.";
            } catch(Exception ex) { Fail(ex); }
            finally { UseWaitCursor=false; }
        }
        void Elevate(object sender,EventArgs e) {
            try {
                Process.Start(new ProcessStartInfo { FileName=Application.ExecutablePath, Verb="runas", UseShellExecute=true, WorkingDirectory=Path.GetDirectoryName(Application.ExecutablePath) });
                Close();
            } catch(System.ComponentModel.Win32Exception e2) {
                status.Text=e2.NativeErrorCode==1223 ? "Demande administrateur annulée." : e2.Message;
            }
        }
        void Fail(Exception ex){ status.Text="Action arrêtée."; MessageBox.Show(this,ex.Message,Text,MessageBoxButtons.OK,MessageBoxIcon.Warning); }
        internal void CheckPreview(string path){
            folder.Text=path; Analyze(null,EventArgs.Empty);
            if(listing.Items.Count!=1 || apply.Enabled) throw new InvalidOperationException("Contrôle de l'aperçu échoué.");
        }
    }
    sealed class FakeStore : IStore {
        internal List<Rule> items=new List<Rule>();
        internal int failAfter=-1, added;
        public List<Rule> Read(){return new List<Rule>(items);}
        public void Add(Rule r){if(added++==failAfter)throw new IOException("test");items.Add(r);}
        public void Remove(string n){items.RemoveAll(r=>r.Name==n);}
    }
    static class Program {
        static void Assert(bool valid, string test) { if(!valid) throw new Exception(test); }
        static void Test(bool ui) {
            var top=Path.Combine(Path.GetTempPath(),"Deyron-Firewall-Test-"+Guid.NewGuid().ToString("N"));
            var child=Path.Combine(top,"Un sous dossier");
            Directory.CreateDirectory(child);
            var first=Path.Combine(top,"App test.exe");
            var second=Path.Combine(child,"Demo.EXE");
            File.WriteAllText(first,"fixture");
            File.WriteAllText(second,"fixture");
            try {
                Scan shallow=Engine.Discover(top,false);
                Scan deep=Engine.Discover(top,true);
                Assert(shallow.Files.Length==1 && deep.Files.Length==2,"Découverte");
                Rule neighbor=new Rule{Name="Règle extérieure"};
                var f=new FakeStore(); f.items.Add(neighbor);
                Assert(Engine.Apply(f,deep)==4 && f.items.Count==5,"Ajout ciblé");
                Assert(f.items.Where(x=>x!=neighbor).All(x=>deep.Files.Contains(x.App) && x.Enabled && x.Profiles==7 && x.Action==0),"Forme ciblée");
                Assert(Engine.Apply(f,deep)==0 && f.items.Count==5,"Idempotence");
                File.Delete(second);
                Assert(Engine.Undo(f,top)==4 && f.items.Single()==neighbor,"Retrait après suppression du fichier");
                var f2=new FakeStore{failAfter=1}; f2.items.Add(neighbor);
                try { Engine.Apply(f2,deep); throw new Exception("Échec attendu"); }
                catch(IOException) { Assert(f2.items.Single()==neighbor,"Retour arrière"); }
                var f3=new FakeStore();
                Rule conflict=Engine.Spec(deep.Folder,first,1); conflict.Marker="Foreign"; f3.items.Add(conflict);
                try { Engine.Apply(f3,deep); throw new Exception("Collision attendue"); }
                catch(InvalidOperationException) { Assert(f3.items.Single()==conflict && Engine.Undo(f3,top)==0,"Collision protégée"); }
                if(ui) {
                    Application.EnableVisualStyles();
                    using(var w=new Window(new FakeStore(),false)) { w.ShowInTaskbar=false; w.Opacity=0; w.Show(); w.CheckPreview(top); w.Close(); }
                }
                Console.WriteLine("OK: scan, contrôle des règles, idempotence, annulation et collision" + (ui ? ", interface" : ""));
            } finally {
                if(File.Exists(second))File.Delete(second);
                if(File.Exists(first))File.Delete(first);
                Directory.Delete(child); Directory.Delete(top);
            }
        }
        [STAThread] static int Main(string[] args) {
            if(args.Length==1 && (args[0]=="--self-test" || args[0]=="--smoke-ui")) {
                try { Test(args[0]=="--smoke-ui"); return 0; }
                catch(Exception e){Console.Error.WriteLine(e);return 1;}
            }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            using(var identity=WindowsIdentity.GetCurrent()) {
                bool admin=new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
                Application.Run(new Window(new WindowsStore(),admin));
            }
            return 0;
        }
    }
}

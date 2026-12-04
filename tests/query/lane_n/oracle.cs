// Copyright (c) 2026 hors<horsicq@gmail.com>
// SPDX-License-Identifier: MIT
using System;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.Emit;

public static class PortableOracle
{
    static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();
    static string Text(string s) => Hex(Encoding.UTF8.GetBytes(s));
    static Guid AsyncKind = new Guid("54FD2AC5-E925-401A-9C2A-F94F171072F8");
    static Guid HoistedKind = new Guid("6DA9A61E-F8C7-4874-BE62-68BC5630DF71");
    static Guid EmbeddedKind = new Guid("0E8A571B-6926-466E-B4AD-8AB04611F5FE");
    public static void Build(string sourcePath, string folder)
    {
        var source = Microsoft.CodeAnalysis.Text.SourceText.From(File.ReadAllText(sourcePath), Encoding.UTF8);
        var syntax = CSharpSyntaxTree.ParseText(source, path: sourcePath);
        var references = ((string)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES")).Split(Path.PathSeparator)
            .Select(p => MetadataReference.CreateFromFile(p));
        foreach (bool embedded in new[]{false,true}) foreach (bool release in new[]{false,true})
        {
            string name = (embedded ? "embedded" : "portable") + (release ? "-release" : "-debug");
            var compilation = CSharpCompilation.Create(name, new[]{syntax}, references,
                new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary,
                    optimizationLevel: release ? OptimizationLevel.Release : OptimizationLevel.Debug,
                    deterministic: true));
            using var pe = File.Create(Path.Combine(folder, name + ".dll"));
            using var pdb = embedded ? null : File.Create(Path.Combine(folder, name + ".pdb"));
            using var link = new MemoryStream(Encoding.UTF8.GetBytes("{\"documents\":{\"*\":\"https://example.invalid/src/*\"}}"));
            var result = compilation.Emit(pe, pdb,
                options: new EmitOptions(debugInformationFormat: embedded ? DebugInformationFormat.Embedded : DebugInformationFormat.PortablePdb,
                    pdbFilePath: Path.Combine(folder, name + ".pdb")),
                sourceLinkStream: link,
                embeddedTexts: new[]{EmbeddedText.FromSource(sourcePath, source)});
            if (!result.Success) throw new Exception(string.Join("\n", result.Diagnostics));
        }
    }
    static byte[] Embedded(MetadataReader r, DocumentHandle doc)
    {
        foreach(var h in r.GetCustomDebugInformation(doc))
        {
            var c = r.GetCustomDebugInformation(h);
            if(r.GetGuid(c.Kind) != EmbeddedKind) continue;
            byte[] data = r.GetBlobBytes(c.Value);
            if(BitConverter.ToInt32(data,0)==0) return data.Skip(4).ToArray();
            using var input = new MemoryStream(data,4,data.Length-4);
            using var deflate = new DeflateStream(input,CompressionMode.Decompress);
            using var output = new MemoryStream(); deflate.CopyTo(output); return output.ToArray();
        }
        return null;
    }
    public static void Dump(string path,string output)
    {
        using var file = File.OpenRead(path);
        MetadataReaderProvider provider = null;
        PEReader pe = null;
        if(file.ReadByte() == 'M')
        {
            file.Position=0; pe=new PEReader(file,PEStreamOptions.LeaveOpen);
            var entries=pe.ReadDebugDirectory().Where(e=>e.Type==DebugDirectoryEntryType.EmbeddedPortablePdb).ToArray();
            provider=entries.Length!=0?pe.ReadEmbeddedPortablePdbDebugDirectoryData(entries[0]):
                MetadataReaderProvider.FromPortablePdbStream(File.OpenRead(Path.ChangeExtension(path,".pdb")));
        }
        else { file.Position=0; provider=MetadataReaderProvider.FromPortablePdbStream(file,MetadataStreamOptions.LeaveOpen); }
        using(provider) using(pe) using(var w=new StreamWriter(output,false,new UTF8Encoding(false)))
        {
            var r=provider.GetMetadataReader();
            if(pe!=null)
            {
                var metadata=pe.GetMetadataReader();
                foreach(var h in metadata.MethodDefinitions)
                {
                    var method=metadata.GetMethodDefinition(h);
                    int length=method.RelativeVirtualAddress==0?0:pe.GetMethodBody(method.RelativeVirtualAddress).GetILReader().Length;
                    w.WriteLine($"L\t{MetadataTokens.GetRowNumber(h)}\t{length}");
                }
            }
            w.WriteLine($"F\t{r.Documents.Count}\t{r.MethodDebugInformation.Count}\t{r.LocalScopes.Count}\t{r.LocalVariables.Count}\t{r.LocalConstants.Count}\t{r.ImportScopes.Count}\t{r.CustomDebugInformation.Count}");
            foreach(var h in r.Documents)
            {
                var d=r.GetDocument(h); var embedded=Embedded(r,h);
                w.WriteLine($"D\t{MetadataTokens.GetRowNumber(h)}\t{Text(r.GetString(d.Name))}\t{Hex(r.GetGuid(d.HashAlgorithm).ToByteArray())}\t{Hex(r.GetGuid(d.Language).ToByteArray())}\t{Hex(r.GetBlobBytes(d.Hash))}\t{(embedded==null?0:1)}\t{Hex(embedded??Array.Empty<byte>())}");
            }
            var reverse=new Dictionary<int,int>();
            foreach(var h in r.MethodDebugInformation)
            {
                var m=r.GetMethodDebugInformation(h); var kickoff=m.GetStateMachineKickoffMethod();
                if(!kickoff.IsNil) reverse[MetadataTokens.GetRowNumber(kickoff)]=MetadataTokens.GetRowNumber(h);
            }
            foreach(var h in r.MethodDebugInformation)
            {
                int rid=MetadataTokens.GetRowNumber(h); var m=r.GetMethodDebugInformation(h);
                int kick=MetadataTokens.GetRowNumber(m.GetStateMachineKickoffMethod());
                int move=kick!=0?rid:reverse.TryGetValue(rid,out int v)?v:0;
                w.WriteLine($"M\t{rid}\t{MetadataTokens.GetRowNumber(m.LocalSignature)}\t{kick}\t{move}");
                foreach(var p in m.GetSequencePoints())
                    w.WriteLine($"P\t{rid}\t{p.Offset}\t{MetadataTokens.GetRowNumber(p.Document)}\t{p.StartLine}\t{p.StartColumn}\t{p.EndLine}\t{p.EndColumn}\t{(p.IsHidden?1:0)}");
            }
            foreach(var h in r.LocalScopes)
            {
                var s=r.GetLocalScope(h); var vars=s.GetLocalVariables(); var cons=s.GetLocalConstants();
                w.WriteLine($"S\t{MetadataTokens.GetRowNumber(h)}\t{MetadataTokens.GetRowNumber(s.Method)}\t{MetadataTokens.GetRowNumber(s.ImportScope)}\t{s.StartOffset}\t{s.EndOffset}\t{vars.Count}\t{cons.Count}");
            }
            foreach(var h in r.LocalVariables)
            {
                var v=r.GetLocalVariable(h);
                w.WriteLine($"V\t{MetadataTokens.GetRowNumber(h)}\t{(int)v.Attributes}\t{v.Index}\t{Text(r.GetString(v.Name))}");
            }
            foreach(var h in r.LocalConstants)
            {
                var c=r.GetLocalConstant(h);
                w.WriteLine($"K\t{MetadataTokens.GetRowNumber(h)}\t{Text(r.GetString(c.Name))}\t{Hex(r.GetBlobBytes(c.Signature))}");
                var b=r.GetBlobReader(c.Signature); byte type=b.ReadByte();
                while(type==0x1f || type==0x20) { b.ReadTypeHandle(); type=b.ReadByte(); }
                if(type==0x11 || type==0x12) b.ReadTypeHandle();
                int length=type==2 || type==4 || type==5?1:type==3 || type==6 || type==7?2:
                    type==8 || type==9 || type==12?4:type==10 || type==11 || type==13?8:b.RemainingBytes;
                byte[] value=b.ReadBytes(length);
                w.WriteLine($"Q\t{MetadataTokens.GetRowNumber(h)}\t{type}\t{Hex(value)}");
            }
            foreach(var h in r.ImportScopes)
            {
                var s=r.GetImportScope(h); int rid=MetadataTokens.GetRowNumber(h),i=0;
                w.WriteLine($"I\t{rid}\t{MetadataTokens.GetRowNumber(s.Parent)}");
                foreach(var d in s.GetImports())
                {
                    int k=(int)d.Kind,assembly=0,type=0; byte[] alias=Array.Empty<byte>(),target=Array.Empty<byte>();
                    if(k>=4) alias=r.GetBlobBytes(d.Alias);
                    if(k==2 || k==6 || k==8) assembly=MetadataTokens.GetRowNumber(d.TargetAssembly);
                    if(k==1 || k==2 || k==4 || k==7 || k==8) target=r.GetBlobBytes(d.TargetNamespace);
                    if(k==3 || k==9) type=MetadataTokens.GetRowNumber(d.TargetType)*4+(d.TargetType.Kind==HandleKind.TypeDefinition?0:d.TargetType.Kind==HandleKind.TypeReference?1:2);
                    w.WriteLine($"J\t{rid}\t{i++}\t{k}\t{assembly}\t{type}\t{Hex(alias)}\t{Hex(target)}");
                }
            }
            foreach(var h in r.CustomDebugInformation)
            {
                var c=r.GetCustomDebugInformation(h); var kind=r.GetGuid(c.Kind);
                int token=MetadataTokens.GetToken(c.Parent),table=(int)((uint)token>>24),rid=token&0xffffff;
                w.WriteLine($"C\t{MetadataTokens.GetRowNumber(h)}\t{table}\t{rid}\t{Hex(kind.ToByteArray())}\t{Hex(r.GetBlobBytes(c.Value))}");
                var b=r.GetBlobReader(c.Value);
                if(kind==AsyncKind)
                {
                    int handler=b.ReadInt32(); w.WriteLine($"A\t{rid}\t{(handler==0?0:1)}\t{unchecked((uint)handler-1)}");
                    int i=0;
                    while(b.RemainingBytes>0) w.WriteLine($"W\t{rid}\t{i++}\t{b.ReadInt32()}\t{b.ReadInt32()}\t{b.ReadCompressedInteger()}");
                }
                if(kind==HoistedKind)
                {
                    int i=0;
                    while(b.RemainingBytes>0) { uint start=b.ReadUInt32(),length=b.ReadUInt32(); w.WriteLine($"H\t{rid}\t{i++}\t{start}\t{start+length}"); }
                }
            }
        }
    }
}

// Copyright (c) 2026 hors<horsicq@gmail.com>
// SPDX-License-Identifier: MIT
using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Collections.Immutable;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.Emit;

public static class EdgeOracle
{
    public static void Build(string sourcePath, string folder)
    {
        var source = Microsoft.CodeAnalysis.Text.SourceText.From(File.ReadAllText(sourcePath), Encoding.UTF8);
        var syntax = CSharpSyntaxTree.ParseText(source, path: sourcePath);
        var references = ((string)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES")).Split(Path.PathSeparator)
            .Select(p => MetadataReference.CreateFromFile(p));
        foreach (bool release in new[] { false, true })
        {
            string name = release ? "edge-release" : "edge-debug";
            var compilation = CSharpCompilation.Create(name, new[] { syntax }, references,
                new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary,
                    optimizationLevel: release ? OptimizationLevel.Release : OptimizationLevel.Debug,
                    deterministic: true));
            using var pe = File.Create(Path.Combine(folder, name + ".dll"));
            using var pdb = File.Create(Path.Combine(folder, name + ".pdb"));
            var result = compilation.Emit(pe, pdb, options: new EmitOptions(
                debugInformationFormat: DebugInformationFormat.PortablePdb,
                pdbFilePath: Path.Combine(folder, name + ".pdb")));
            if (!result.Success) throw new Exception(string.Join("\n", result.Diagnostics));
        }
        var metadata = new MetadataBuilder();
        var counts = new int[64];
        counts[0] = 1;
        counts[6] = 4;
        var builder = new PortablePdbBuilder(metadata, ImmutableArray.Create(counts), default,
            blobs => new BlobContentId(new Guid("00000000-0000-0000-0000-000000000001"), 1));
        var output = new BlobBuilder();
        builder.Serialize(output);
        File.WriteAllBytes(Path.Combine(folder, "empty-methods.pdb"), output.ToArray());
        using var provider = MetadataReaderProvider.FromPortablePdbStream(File.OpenRead(Path.Combine(folder, "edge-debug.pdb")));
        var id = provider.GetMetadataReader().DebugMetadataHeader.Id.ToArray();
        var emptyMetadata = new MetadataBuilder();
        counts[6] = 2;
        var pairedBuilder = new PortablePdbBuilder(emptyMetadata, ImmutableArray.Create(counts), default,
            blobs => new BlobContentId(new Guid(id.Take(16).ToArray()), BitConverter.ToUInt32(id, 16)));
        var pairedOutput = new BlobBuilder();
        pairedBuilder.Serialize(pairedOutput);
        File.WriteAllBytes(Path.Combine(folder, "empty-mdi.pdb"), pairedOutput.ToArray());
        File.Copy(Path.Combine(folder, "edge-debug.dll"), Path.Combine(folder, "empty-mdi.dll"), true);
    }

    public static void CheckInvalidSequence(string path, string output)
    {
        using var provider = MetadataReaderProvider.FromPortablePdbStream(File.OpenRead(path));
        var reader = provider.GetMetadataReader();
        var method = reader.GetMethodDebugInformation(MetadataTokens.MethodDebugInformationHandle(1));
        int signature = MetadataTokens.GetRowNumber(method.LocalSignature);
        try
        {
            method.GetSequencePoints().ToArray();
            throw new Exception("SRM unexpectedly accepted a missing initial document");
        }
        catch (BadImageFormatException error)
        {
            File.WriteAllText(output, $"SRM_REJECTS_SIGNATURE_ONLY_DOCUMENT_ZERO: signature={signature}; {error.Message}\n");
        }
    }

    public static void Inspect(string path, string output)
    {
        using var provider = MetadataReaderProvider.FromPortablePdbStream(File.OpenRead(path));
        var reader = provider.GetMetadataReader();
        using var writer = new StreamWriter(output, false, new UTF8Encoding(false));
        writer.WriteLine($"SRM_OPEN_OK {Path.GetFileName(path)} MDI={reader.MethodDebugInformation.Count}");
        foreach (var handle in reader.LocalConstants)
        {
            var constant = reader.GetLocalConstant(handle);
            writer.WriteLine($"CONSTANT {reader.GetString(constant.Name)} {Convert.ToHexString(reader.GetBlobBytes(constant.Signature))}");
        }
        foreach (var handle in reader.MethodDebugInformation)
        {
            var method = reader.GetMethodDebugInformation(handle);
            writer.WriteLine($"METHOD {MetadataTokens.GetRowNumber(handle)} DOCUMENT={MetadataTokens.GetRowNumber(method.Document)} LOCAL_SIGNATURE={MetadataTokens.GetRowNumber(method.LocalSignature)} POINTS={method.GetSequencePoints().Count()}");
        }
        string pePath = Path.ChangeExtension(path, ".dll");
        if (File.Exists(pePath))
        {
            using var pe = new PEReader(File.OpenRead(pePath));
            var metadata = pe.GetMetadataReader();
            foreach (var handle in metadata.MethodDefinitions)
            {
                var method = metadata.GetMethodDefinition(handle);
                if (method.RelativeVirtualAddress == 0) continue;
                var body = pe.GetMethodBody(method.RelativeVirtualAddress);
                writer.WriteLine($"PE_METHOD {MetadataTokens.GetRowNumber(handle)} LOCAL_SIGNATURE={MetadataTokens.GetRowNumber(body.LocalSignature)}");
            }
        }
    }
}

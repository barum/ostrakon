// SPDX-License-Identifier: Apache-2.0
package com.ostrakon.claims;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;

/**
 * TESS-00091 claim validation, Java leg. Reads tools/claims/claims.json, runs
 * every claim whose "languages" lists "java", and writes the verdicts.
 *
 * <pre>
 *   Claims --root DIR [--out FILE] [--check FILE] [--only ID[,ID...]]
 * </pre>
 *
 * --check compares the verdicts (not the measured numbers) with a committed
 * results file and exits 1 on any difference.
 */
public final class Claims {
    private Claims() {}

    private record Impl(String evidence, Callable<R> run) {}

    private static final Map<String, Impl> IMPLS = new LinkedHashMap<>();

    private static void reg(String id, String evidence, Callable<R> run) { IMPLS.put(id, new Impl(evidence, run)); }

    static {
        reg("C-ID-001", "IdClaims.layout", IdClaims::layout);
        reg("C-ID-002", "IdClaims.randomness", IdClaims::randomness);
        reg("C-ID-003", "IdClaims.encodings", IdClaims::encodings);
        reg("C-ID-004", "IdClaims.crockfordAliases", IdClaims::crockfordAliases);
        reg("C-ID-005", "IdClaims.padBits", IdClaims::padBits);
        reg("C-ID-006", "IdClaims.sortOrder", IdClaims::sortOrder);
        reg("C-ID-007", "IdClaims.sortedness", IdClaims::sortedness);
        reg("C-ID-008", "IdClaims.intraMsMonotonic", IdClaims::intraMsMonotonic);
        reg("C-ID-009", "IdClaims.throughput", IdClaims::throughput);
        reg("C-ID-010", "IdClaims.hlcDrift", IdClaims::hlcDrift);
        reg("C-ID-014", "IdClaims.btreeAppend", IdClaims::btreeAppend);
        reg("C-ID-019", "IdClaims.noAuthenticity", IdClaims::noAuthenticity);
        reg("C-ID-020", "IdClaims.uuidv4Facts", IdClaims::uuidv4Facts);
        reg("C-ID-033", "IdClaims.hlcCausality", IdClaims::hlcCausality);
        reg("C-ID-037", "IdClaims.ksuidFacts", IdClaims::ksuidFacts);
        reg("C-ID-042", "IdClaims.summaryTable", IdClaims::summaryTable);
        reg("C-ID-048", "IdClaims.foreignFormats", IdClaims::foreignFormats);
        reg("C-ID-049", "IdClaims.variantSweep", IdClaims::variantSweep);
        reg("C-ID-054", "IdClaims.uuidv7Method2", IdClaims::uuidv7Method2);
        reg("C-ID-057", "IdClaims.clusterArithmetic", IdClaims::clusterArithmetic);
        reg("C-HASH-001", "HashClaims.layout", HashClaims::layout);
        reg("C-HASH-002", "HashClaims.encodings", HashClaims::encodings);
        reg("C-HASH-003", "HashClaims.padBits", HashClaims::padBits);
        reg("C-HASH-004", "HashClaims.crockfordAliases", HashClaims::crockfordAliases);
        reg("C-HASH-005", "HashClaims.sortOrder", HashClaims::sortOrder);
        reg("C-HASH-006", "HashClaims.tailIdentity", HashClaims::tailIdentity);
        reg("C-HASH-013", "HashClaims.forgedHeader", HashClaims::forgedHeader);
        reg("C-HASH-014", "HashClaims.variantSweep", HashClaims::variantSweep);
        reg("C-HASH-017", "HashClaims.hashOnly", HashClaims::hashOnly);
        reg("C-HASH-019", "HashClaims.pinRecovery", HashClaims::pinRecovery);
        reg("C-HASH-020", "HashClaims.keyless", HashClaims::keyless);
        reg("C-SEAL-001", "SealClaims.layout", SealClaims::layout);
        reg("C-SEAL-002", "SealClaims.independentDerivation", SealClaims::independentDerivation);
        reg("C-SEAL-003", "SealClaims.suiteSweep", SealClaims::suiteSweep);
        reg("C-SEAL-004", "SealClaims.variantSweep", SealClaims::variantSweep);
        reg("C-SEAL-011", "SealClaims.suiteRewrite", SealClaims::suiteRewrite);
        reg("C-SEAL-012", "SealClaims.commitment", SealClaims::commitment);
        reg("C-SEAL-015", "SealClaims.deterministicNonce", SealClaims::deterministicNonce);
        reg("C-SEAL-016", "SealClaims.singleError", SealClaims::singleError);
        reg("C-SEAL-017", "SealClaims.freshRandomness", SealClaims::freshRandomness);
        reg("C-SEAL-018", "SealClaims.adInClear", SealClaims::adInClear);
        reg("C-SEAL-019", "SealClaims.nonProperties", SealClaims::nonProperties);
        reg("C-SEAL-021", "SealClaims.polyglot", SealClaims::polyglot);
        reg("C-SEAL-022", "SealClaims.seedSizes", SealClaims::seedSizes);
        reg("C-SEAL-023", "SealClaims.mlkemSizes", SealClaims::mlkemSizes);
        reg("C-SEAL-024", "SealClaims.mlkemCost", SealClaims::mlkemCost);
        reg("C-SEAL-026", "SealClaims.aeadThroughput", SealClaims::aeadThroughput);
        reg("C-UMB-001", "UmbClaims.registrySweep", UmbClaims::registrySweep);
        reg("C-UMB-002", "UmbClaims.sentinelBuffers", UmbClaims::sentinelBuffers);
        reg("C-UMB-003", "UmbClaims.sharedPrefix", UmbClaims::sharedPrefix);
        reg("C-UMB-004", "UmbClaims.minTimestamp", UmbClaims::minTimestamp);
        reg("C-UMB-005", "UmbClaims.idIndependence", UmbClaims::idIndependence);
        reg("C-UMB-006", "UmbClaims.placeholders", UmbClaims::placeholders);
        reg("C-UMB-007", "UmbClaims.adBinding", UmbClaims::adBinding);
        reg("C-UMB-008", "UmbClaims.hashAsAd", UmbClaims::hashAsAd);
        reg("C-UMB-009", "UmbClaims.pinTail", UmbClaims::pinTail);
        reg("C-UMB-011", "UmbClaims.sizes", UmbClaims::sizes);
        reg("C-UMB-012", "UmbClaims.eightLanguages", UmbClaims::eightLanguages);
        reg("C-UMB-016", "UmbClaims.csprngOnly", UmbClaims::csprngOnly);
    }

    @SuppressWarnings("unchecked")
    public static void main(String[] args) throws Exception {
        if (args.length == 2 && args[0].equals("--child-hash")) {
            System.out.println(HashClaims.childHash(args[1]));
            return;
        }
        if (args.length == 1 && args[0].equals("--child-mlkem-expanded")) {
            System.out.println(SealClaims.childMlkemExpanded());
            return;
        }
        String root = null, out = null, checkFile = null, only = null;
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--root": root = args[++i]; break;
                case "--out": out = args[++i]; break;
                case "--check": checkFile = args[++i]; break;
                case "--only": only = args[++i]; break;
                default: throw new IllegalArgumentException("unknown argument " + args[i]);
            }
        }
        if (root == null) throw new IllegalArgumentException("--root is required");
        Util.root = Path.of(root).toAbsolutePath().normalize();
        Map<String, Object> doc = (Map<String, Object>) Json.parse(Files.readString(Util.root.resolve("tools/claims/claims.json")));
        List<Map<String, Object>> claims = new ArrayList<>();
        for (Map<String, Object> c : (List<Map<String, Object>>) doc.get("claims")) {
            if (((List<Object>) c.get("languages")).contains("java")) claims.add(c);
        }
        for (Map<String, Object> c : claims) {
            if (!IMPLS.containsKey((String) c.get("id"))) throw new IllegalStateException("no Java test for " + c.get("id"));
        }
        if (IMPLS.size() != claims.size()) throw new IllegalStateException("Java tests for claims not listed for java: " + IMPLS.keySet());
        List<String> onlyIds = only == null ? null : List.of(only.split(","));

        StringBuilder json = new StringBuilder();
        json.append("{\n  \"language\": \"java\",\n  \"toolchain\": ").append(Json.quote(toolchain())).append(",\n  \"claims\": [\n");
        Map<String, String> verdicts = new LinkedHashMap<>();
        boolean errors = false, first = true;
        for (Map<String, Object> c : claims) {
            String id = (String) c.get("id");
            if (onlyIds != null && !onlyIds.contains(id)) continue;
            Impl impl = IMPLS.get(id);
            long c0 = Util.cpuNanos(), w0 = System.nanoTime();
            R r;
            try {
                r = impl.run().call();
            } catch (Util.Fail f) {
                r = new R("refuted", "property failed: " + f.getMessage(), "A checked property did not hold; see measured.");
            } catch (Throwable t) {
                errors = true;
                r = new R("error", t.toString(), "harness error");
                t.printStackTrace();
            }
            verdicts.put(id, r.verdict());
            System.err.printf("%-11s %-16s %5.1fs wall %5.1fs cpu  %s%n", id, r.verdict(), (System.nanoTime() - w0) / 1e9,
                (Util.cpuNanos() - c0) / 1e9, impl.evidence());
            if (!first) json.append(",\n");
            first = false;
            json.append("    {\"id\": ").append(Json.quote(id))
                .append(", \"verdict\": ").append(Json.quote(r.verdict()))
                .append(", \"measured\": ").append(Json.quote(r.measured()))
                .append(", \"expected\": ").append(Json.quote(String.valueOf(c.get("expected"))))
                .append(", \"evidence\": ").append(Json.quote(impl.evidence()))
                .append(", \"notes\": ").append(Json.quote(r.notes())).append('}');
        }
        json.append("\n  ]\n}\n");
        if (out != null) Files.writeString(Path.of(out), json.toString());
        else if (checkFile == null) System.out.print(json);
        Map<String, Long> counts = new LinkedHashMap<>();
        for (String v : verdicts.values()) counts.merge(v, 1L, Long::sum);
        System.err.println("verdicts: " + counts);
        int rc = errors ? 2 : 0;
        if (checkFile != null) {
            Map<String, Object> committed = (Map<String, Object>) Json.parse(Files.readString(Path.of(checkFile)));
            Map<String, String> want = new LinkedHashMap<>();
            for (Map<String, Object> c : (List<Map<String, Object>>) committed.get("claims")) want.put((String) c.get("id"), (String) c.get("verdict"));
            if (onlyIds == null && !want.keySet().equals(verdicts.keySet())) {
                System.err.println("check: claim set differs from " + checkFile);
                rc = Math.max(rc, 1);
            }
            for (Map.Entry<String, String> e : verdicts.entrySet()) {
                if (!e.getValue().equals(want.get(e.getKey()))) {
                    System.err.println("check: " + e.getKey() + " verdict " + e.getValue() + " != committed " + want.get(e.getKey()));
                    rc = Math.max(rc, 1);
                }
            }
            System.err.println(rc == 0 ? "check: verdicts match " + checkFile : "check: FAILED");
        }
        System.exit(rc);
    }

    static String toolchain() {
        return "openjdk version \"" + System.getProperty("java.version") + "\" " + System.getProperty("java.version.date", "")
            + " (" + System.getProperty("java.vm.name") + ", build " + System.getProperty("java.runtime.version") + ")";
    }
}

/*
 * Digital Forensics Evidence Management System
 * Java 17
 *
 * Features:
 * - Evidence acquisition through verified file copying.
 * - SHA-256 integrity hashing.
 * - Chain-of-custody management.
 * - Tamper detection.
 * - Evidence manifest creation.
 * - File-size and hash verification.
 *
 * Requirements: Java 17.
 */

import java.io.BufferedInputStream;
import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.channels.FileChannel;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

public class DigitalForensics {

    private static final String ZERO_HASH = "0".repeat(64);

    static class ForensicException extends Exception {
        ForensicException(String message) {
            super(message);
        }
    }

    static void validate(String value, String field)
            throws ForensicException {

        if (value == null || value.isEmpty() ||
                value.length() > 128 ||
                value.chars().anyMatch(
                        c -> c < 32 || c == 127)) {
            throw new ForensicException("Invalid " + field + ".");
        }
    }

    static String sha256(Path file)
            throws IOException, NoSuchAlgorithmException {

        MessageDigest digest = MessageDigest.getInstance("SHA-256");

        try (BufferedInputStream input =
                     new BufferedInputStream(Files.newInputStream(file))) {

            byte[] buffer = new byte[1024 * 1024];
            int count;

            while ((count = input.read(buffer)) != -1) {
                digest.update(buffer, 0, count);
            }
        }

        return HexFormat.of().formatHex(digest.digest());
    }

    static String encode(String value) {
        return HexFormat.of().formatHex(
                value.getBytes(StandardCharsets.UTF_8)
        );
    }

    static String decode(String value) throws ForensicException {
        try {
            return new String(
                    HexFormat.of().parseHex(value),
                    StandardCharsets.UTF_8
            );
        } catch (IllegalArgumentException error) {
            throw new ForensicException("Invalid encoded ledger field.");
        }
    }

    static String eventHash(
            String sequence,
            String timestamp,
            String action,
            String actor,
            String details,
            String previous
    ) throws NoSuchAlgorithmException {

        String canonical = String.join(
                "|", sequence, timestamp, action,
                actor, details, previous
        );

        MessageDigest digest = MessageDigest.getInstance("SHA-256");

        return HexFormat.of().formatHex(
                digest.digest(canonical.getBytes(StandardCharsets.UTF_8))
        );
    }

    static List<String[]> readLedger(Path vault)
            throws IOException, ForensicException {

        Path ledger = vault.resolve("custody.tsv");
        List<String[]> events = new ArrayList<>();

        if (!Files.exists(ledger)) {
            return events;
        }

        try (BufferedReader reader = Files.newBufferedReader(ledger)) {
            String line;

            while ((line = reader.readLine()) != null) {
                String[] fields = line.split("\\t", -1);

                if (fields.length != 7) {
                    throw new ForensicException(
                            "Malformed custody ledger."
                    );
                }

                events.add(fields);
            }
        }

        return events;
    }

    static void verifyCustody(Path vault)
            throws IOException, ForensicException,
            NoSuchAlgorithmException {

        List<String[]> events = readLedger(vault);

        String previous = ZERO_HASH;
        int expectedSequence = 1;

        for (String[] event : events) {
            if (Integer.parseInt(event[0]) != expectedSequence++) {
                throw new ForensicException(
                        "Custody sequence mismatch."
                );
            }

            if (!event[5].equals(previous)) {
                throw new ForensicException(
                        "Custody chain linkage failure."
                );
            }

            String calculated = eventHash(
                    event[0], event[1], event[2],
                    event[3], event[4], event[5]
            );

            if (!calculated.equals(event[6])) {
                throw new ForensicException(
                        "Custody integrity failure."
                );
            }

            previous = calculated;
        }
    }

    static void appendEvent(
            Path vault,
            String action,
            String actor,
            String details
    ) throws IOException, ForensicException,
            NoSuchAlgorithmException {

        verifyCustody(vault);

        List<String[]> events = readLedger(vault);

        String sequence = Integer.toString(events.size() + 1);
        String timestamp = Instant.now().toString();
        String encodedActor = encode(actor);
        String encodedDetails = encode(details);

        String previous = events.isEmpty()
                ? ZERO_HASH
                : events.get(events.size() - 1)[6];

        String hash = eventHash(
                sequence, timestamp, action,
                encodedActor, encodedDetails, previous
        );

        Path ledger = vault.resolve("custody.tsv");

        try (BufferedWriter writer = Files.newBufferedWriter(
                ledger,
                StandardCharsets.UTF_8,
                StandardOpenOption.CREATE,
                StandardOpenOption.WRITE,
                StandardOpenOption.APPEND
        )) {
            writer.write(String.join(
                    "\t", sequence, timestamp, action,
                    encodedActor, encodedDetails, previous, hash
            ));
            writer.newLine();
        }
    }

    static void atomicWrite(Path target, String content)
            throws IOException {

        Path temporary = Files.createTempFile(
                target.getParent(), ".forensic-", ".tmp"
        );

        try {
            Files.writeString(
                    temporary, content,
                    StandardCharsets.UTF_8
            );

            try (FileChannel channel = FileChannel.open(
                    temporary, StandardOpenOption.WRITE)) {
                channel.force(true);
            }

            try {
                Files.move(
                        temporary, target,
                        StandardCopyOption.ATOMIC_MOVE
                );
            } catch (AtomicMoveNotSupportedException error) {
                Files.move(temporary, target);
            }
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    static String manifestValue(
            Path manifest, String key
    ) throws IOException, ForensicException {

        try (BufferedReader reader = Files.newBufferedReader(manifest)) {
            String line;

            while ((line = reader.readLine()) != null) {
                if (line.startsWith(key + "=")) {
                    return line.substring(key.length() + 1);
                }
            }
        }

        throw new ForensicException(
                "Missing manifest field: " + key
        );
    }

    static void acquire(
            Path source,
            Path vault,
            String caseId,
            String evidenceId,
            String collector
    ) throws Exception {

        validate(caseId, "case ID");
        validate(evidenceId, "evidence ID");
        validate(collector, "collector");

        if (Files.isSymbolicLink(source) ||
                !Files.isRegularFile(source,
                        LinkOption.NOFOLLOW_LINKS)) {
            throw new ForensicException(
                    "Source must be an existing regular file."
            );
        }

        Files.createDirectories(vault);

        Path evidence = vault.resolve(evidenceId + ".evidence");
        Path manifest = vault.resolve(
                evidenceId + ".manifest"
        );

        if (Files.exists(evidence) || Files.exists(manifest)) {
            throw new ForensicException("Evidence ID already exists.");
        }

        long sourceSize = Files.size(source);
        String sourceHash = sha256(source);

        Path temporary = Files.createTempFile(
                vault, ".acquisition-", ".tmp"
        );

        try {
            Files.copy(
                    source, temporary,
                    StandardCopyOption.REPLACE_EXISTING
            );

            if (Files.size(temporary) != sourceSize ||
                    !sha256(temporary).equals(sourceHash)) {
                throw new ForensicException(
                        "Acquisition verification failed."
                );
            }

            try {
                Files.move(
                        temporary, evidence,
                        StandardCopyOption.ATOMIC_MOVE
                );
            } catch (AtomicMoveNotSupportedException error) {
                Files.move(temporary, evidence);
            }
        } finally {
            Files.deleteIfExists(temporary);
        }

        String content =
                "case_id=" + encode(caseId) + "\n" +
                "evidence_id=" + encode(evidenceId) + "\n" +
                "source_name=" + encode(source.getFileName().toString()) + "\n" +
                "evidence_file=" + encode(evidence.getFileName().toString()) + "\n" +
                "collector=" + encode(collector) + "\n" +
                "acquisition_time=" + Instant.now() + "\n" +
                "file_size=" + sourceSize + "\n" +
                "hash_algorithm=SHA-256\n" +
                "source_sha256=" + sourceHash + "\n" +
                "evidence_sha256=" + sourceHash + "\n" +
                "method=Verified file-level copy\n";

        atomicWrite(manifest, content);

        appendEvent(
                vault,
                "ACQUISITION",
                collector,
                caseId + "|" + evidenceId + "|" + sourceHash
        );

        System.out.println("Evidence acquired successfully.");
        System.out.println("SHA-256: " + sourceHash);
        System.out.println("Size: " + sourceSize + " bytes");
    }

    static void transfer(
            Path vault,
            String evidenceId,
            String actor,
            String recipient,
            String location,
            String reason
    ) throws Exception {

        validate(evidenceId, "evidence ID");
        validate(actor, "actor");
        validate(recipient, "recipient");
        validate(location, "location");
        validate(reason, "reason");

        Path manifest = vault.resolve(
                evidenceId + ".manifest"
        );

        if (!Files.isRegularFile(manifest)) {
            throw new ForensicException("Evidence manifest not found.");
        }

        verifyCustody(vault);

        appendEvent(
                vault,
                "TRANSFER",
                actor,
                evidenceId + "|" + recipient +
                        "|" + location + "|" + reason
        );

        System.out.println("Custody transfer recorded.");
    }

    static void verify(Path vault, String evidenceId)
            throws Exception {

        validate(evidenceId, "evidence ID");

        Path manifest = vault.resolve(
                evidenceId + ".manifest"
        );

        if (!Files.isRegularFile(manifest)) {
            throw new ForensicException("Manifest not found.");
        }

        String evidenceName = decode(
                manifestValue(manifest, "evidence_file")
        );

        Path evidence = vault.resolve(evidenceName).normalize();

        if (!evidence.getParent().equals(vault.normalize()) ||
                Files.isSymbolicLink(evidence) ||
                !Files.isRegularFile(evidence,
                        LinkOption.NOFOLLOW_LINKS)) {
            throw new ForensicException("Invalid evidence file.");
        }

        String expectedHash = manifestValue(
                manifest, "evidence_sha256"
        );

        long expectedSize = Long.parseLong(
                manifestValue(manifest, "file_size")
        );

        String actualHash = sha256(evidence);
        long actualSize = Files.size(evidence);

        verifyCustody(vault);

        boolean valid = expectedHash.equals(actualHash) &&
                expectedSize == actualSize;

        System.out.println("Evidence ID: " + evidenceId);
        System.out.println("SHA-256: " + actualHash);
        System.out.println("Integrity: " +
                (valid ? "VERIFIED" : "FAILED"));

        if (!valid) {
            throw new ForensicException(
                    "Evidence integrity verification failed."
            );
        }
    }

    static void usage() {
        System.out.println("""
                Digital Forensics Evidence Manager

                Acquisition:
                java DigitalForensics acquire SOURCE VAULT CASE_ID EVIDENCE_ID COLLECTOR

                Transfer:
                java DigitalForensics transfer VAULT EVIDENCE_ID ACTOR RECIPIENT LOCATION REASON

                Verification:
                java DigitalForensics verify VAULT EVIDENCE_ID
                """);
    }

    public static void main(String[] args) {
        try {
            if (args.length == 0) {
                usage();
                System.exit(1);
            }

            switch (args[0]) {
                case "acquire" -> {
                    if (args.length != 6) {
                        throw new ForensicException(
                                "Invalid acquisition arguments."
                        );
                    }

                    acquire(
                            Path.of(args[1]).toAbsolutePath().normalize(),
                            Path.of(args[2]).toAbsolutePath().normalize(),
                            args[3], args[4], args[5]
                    );
                }

                case "transfer" -> {
                    if (args.length != 7) {
                        throw new ForensicException(
                                "Invalid transfer arguments."
                        );
                    }

                    transfer(
                            Path.of(args[1]).toAbsolutePath().normalize(),
                            args[2], args[3], args[4], args[5], args[6]
                    );
                }

                case "verify" -> {
                    if (args.length != 3) {
                        throw new ForensicException(
                                "Invalid verification arguments."
                        );
                    }

                    verify(
                            Path.of(args[1]).toAbsolutePath().normalize(),
                            args[2]
                    );
                }

                default -> {
                    usage();
                    throw new ForensicException("Unknown command.");
                }
            }

        } catch (Exception error) {
            System.err.println("ERROR: " + error.getMessage());
            System.exit(1);
        }
    }
}

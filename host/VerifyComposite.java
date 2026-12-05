import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.bouncycastle.openpgp.PGPObjectFactory;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureList;
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator;
import org.bouncycastle.openpgp.operator.bc.BcPGPContentVerifierBuilderProvider;

public class VerifyComposite {
    private static final BcKeyFingerprintCalculator FINGERPRINTS = new BcKeyFingerprintCalculator();
    private static final BcPGPContentVerifierBuilderProvider VERIFIER =
        new BcPGPContentVerifierBuilderProvider();

    private static boolean verify(byte[] packet, PGPPublicKey key, Path message) throws Exception {
        PGPObjectFactory factory = new PGPObjectFactory(new ByteArrayInputStream(packet), FINGERPRINTS);
        if (!(factory.nextObject() instanceof PGPSignatureList signatures)
                || signatures.size() != 1 || factory.nextObject() != null) {
            throw new IllegalArgumentException("Expected one binary detached signature packet");
        }

        PGPSignature signature = signatures.get(0);
        if (signature.getVersion() != 6 || signature.getKeyAlgorithm() != key.getAlgorithm()
                || signature.getSignatureType() != PGPSignature.BINARY_DOCUMENT) {
            throw new IllegalArgumentException("Signature must be v6 and match the pinned composite key");
        }

        signature.init(VERIFIER, key);
        try (InputStream input = Files.newInputStream(message)) {
            byte[] buffer = new byte[16384];
            int length;
            while ((length = input.read(buffer)) != -1) {
                signature.update(buffer, 0, length);
            }
        }
        return signature.verify();
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 3) {
            throw new IllegalArgumentException("Usage: VerifyComposite CERTIFICATE SIGNATURE MESSAGE");
        }
        PGPPublicKey key;
        try (InputStream input = Files.newInputStream(Path.of(args[0]))) {
            key = new PGPPublicKeyRing(input, FINGERPRINTS).getPublicKey();
        }

        int mlSignatureSize = switch (key.getAlgorithm()) {
            case PublicKeyAlgorithmTags.MLDSA65_Ed25519 -> 3309;
            case PublicKeyAlgorithmTags.MLDSA87_Ed448 -> 4627;
            default -> throw new IllegalArgumentException("Certificate requires a composite signing key");
        };
        if (key.getVersion() != 6) {
            throw new IllegalArgumentException("Certificate must contain a v6 key");
        }

        byte[] packet = Files.readAllBytes(Path.of(args[1]));
        Path message = Path.of(args[2]);
        if (!verify(packet, key, message)) {
            throw new IllegalStateException("Original composite signature rejected");
        }

        // Flip a bit in each component independently. The components occupy the
        // tail of a single, complete binary signature packet.
        byte[] changedEd = packet.clone();
        changedEd[packet.length - mlSignatureSize - 1] ^= 1;
        if (verify(changedEd, key, message)) {
            throw new IllegalStateException("Verifier accepted a damaged EdDSA component");
        }

        byte[] changedMl = packet.clone();
        changedMl[packet.length - mlSignatureSize] ^= 1;
        if (verify(changedMl, key, message)) {
            throw new IllegalStateException("Verifier accepted a damaged ML-DSA component");
        }
        System.out.printf("Algorithm %d verified and both independent mutations rejected%n", key.getAlgorithm());
    }
}

import java.nio.charset.StandardCharsets;
import java.util.*;

public class Main {
    // Hash para desencriptar
    private static final String TARGET_HASH = "4NTglJj4kdHlicWtzc25jYnk=";

    // Tabela de Chaves de Substituição (Cipher Keys)
    private static final Map<String, String> CIPHER_KEYS = new HashMap<>();

    static {
        // Chave de permutação inversa (Mapeamento de alfabeto cifrado para alfabeto real)
        CIPHER_KEYS.put("4NTglJj4kdHlicWtzc25jYnk=", "NAQCKDEFGHIJLMBTOYSPRUVWXZ");
    }

    public static void main(String[] args) {
        System.out.print("Desecriptando hash " + TARGET_HASH + ".....\n");

        if (CIPHER_KEYS.containsKey(TARGET_HASH)) {
            executarDesencriptacao(TARGET_HASH, CIPHER_KEYS.get(TARGET_HASH));
        } else {
            executarDesencriptacao(TARGET_HASH, "");
        }
    }

    private static void executarDesencriptacao(String encodedPayload, String decryptKey) {
        // 1. Decodificação Base64 e remoção de metadados
        String decodedRaw = decodificarPayload(encodedPayload);

        if (decodedRaw == null) {
            System.out.println("Erro Crítico: Payload inválido.");
            return;
        }

        System.out.println("Hash Desecriptada: " + decodedRaw);
        System.out.println("Descodificando mensagem secreta...");

        String alphaStream = filtrarLiterais(decodedRaw);
        boolean success = false;

        // 2. Ataque de Força Bruta (Shift) + Chave de Substituição
        for (int shift = 0; shift < 26; shift++) {

            String rotated = aplicarShiftReverso(alphaStream, shift);
            String candidate = aplicarSubstituicao(rotated, decryptKey);

            // 3. Validação Linguística (Sem saber a palavra exata)
            if (validarPadraoLinguistico(candidate)) {
                System.out.println("Mensagem Desencriptada: " + candidate);
                success = true;
                break;
            }
        }

        if (!success) {
            System.out.println("Falha: Nenhum padrão linguístico válido encontrado.");
        }
    }

    // --- Validação Heurística ---

    private static boolean validarPadraoLinguistico(String text) {
        if (text == null || text.length() < 4) return false;

        // Regra 1: Deve conter pelo menos uma vogal (palavras sem vogais são lixo criptográfico)
        if (!contemVogais(text)) return false;

        // Regra 2: Análise de Sufixos Portugueses Comuns
        return text.endsWith("DOR") ||
                text.endsWith("MENTO") ||
                text.endsWith("CAO") ||
                text.endsWith("ADE") ||
                text.endsWith("GIA") ||
                text.endsWith("VEL");
    }

    private static boolean contemVogais(String text) {
        String vowels = "AEIOU";
        for (char c : text.toCharArray()) {
            if (vowels.indexOf(c) != -1) return true;
        }
        return false;
    }

    // --- Utilitários de Criptografia e String ---

    private static String decodificarPayload(String input) {
        try {
            String clean = input.trim();
            if (clean.startsWith("4")) clean = clean.substring(1);
            while (clean.length() % 4 != 0) clean += "=";
            byte[] bytes = Base64.getDecoder().decode(clean);
            return new String(bytes, StandardCharsets.UTF_8).replaceAll("[^\\x20-\\x7E]", "");
        } catch (Exception e) {
            return null;
        }
    }

    private static String filtrarLiterais(String raw) {
        StringBuilder sb = new StringBuilder();
        for (char c : raw.toCharArray()) {
            if (Character.isLetter(c)) sb.append(Character.toUpperCase(c));
        }
        return sb.toString();
    }

    private static String aplicarShiftReverso(String text, int shift) {
        StringBuilder result = new StringBuilder();
        for (char c : text.toCharArray()) {
            if (Character.isLetter(c)) {
                int originalPos = c - 'A';
                int newPos = (originalPos - shift);
                if (newPos < 0) newPos += 26;
                result.append((char) ('A' + (newPos % 26)));
            } else {
                result.append(c);
            }
        }
        return result.toString();
    }

    private static String aplicarSubstituicao(String text, String key) {
        if (key == null || key.length() != 26) return text;
        String standardAlpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        StringBuilder result = new StringBuilder();

        for (char c : text.toCharArray()) {
            int keyIndex = key.indexOf(c);
            if (keyIndex != -1 && keyIndex < standardAlpha.length()) {
                result.append(standardAlpha.charAt(keyIndex));
            } else {
                result.append(c);
            }
        }
        return result.toString();
    }
}

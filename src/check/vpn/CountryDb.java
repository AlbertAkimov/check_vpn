package check.vpn;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.Reader;
import java.io.StringReader;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.YearMonth;
import java.util.ArrayList;
import java.util.zip.GZIPInputStream;

final class CountryDb implements CountryLookup {
    private final int[] starts;
    private final int[] ends;
    private final String[] countries;

    private CountryDb(int[] starts, int[] ends, String[] countries) {
        this.starts = starts;
        this.ends = ends;
        this.countries = countries;
    }

    boolean isEmpty() {
        return starts.length == 0;
    }

    int size() {
        return starts.length;
    }

    @Override
    public String country(String ip) {
        if (!Ip.isPublic(ip) || starts.length == 0) {
            return null;
        }
        int value = Ip.toInt(ip);
        int low = 0;
        int high = starts.length - 1;
        int found = -1;
        while (low <= high) {
            int mid = (low + high) >>> 1;
            if (Integer.compareUnsigned(starts[mid], value) <= 0) {
                found = mid;
                low = mid + 1;
            } else {
                high = mid - 1;
            }
        }
        if (found < 0 || Integer.compareUnsigned(value, ends[found]) > 0) {
            return null;
        }
        String code = countries[found];
        if (code == null || code.equals("ZZ") || code.equals("XX") || code.isBlank()) {
            return null;
        }
        return code;
    }

    static CountryDb fromCsv(String csv) throws IOException {
        try (Reader reader = new StringReader(csv)) {
            return read(new BufferedReader(reader));
        }
    }

    static CountryDb load(Path dir) {
        Path file = dir.resolve("dbip-country-lite.csv.gz");
        try {
            if (needsRefresh(file)) {
                download(file);
            }
        } catch (Exception e) {
            Log.warn("Не удалось обновить базу стран: " + e.getMessage());
        }
        if (!Files.isRegularFile(file)) {
            Log.warn("Базы стран нет. Пока не смогу отличить Россию от других стран и ничего не буду отключать.");
            return new CountryDb(new int[0], new int[0], new String[0]);
        }
        try (var in = new GZIPInputStream(Files.newInputStream(file));
             var reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            CountryDb db = read(reader);
            Log.info("База стран загружена: " + db.size() + " диапазонов, DB-IP (https://db-ip.com/).");
            return db;
        } catch (IOException e) {
            Log.warn("База стран повреждена: " + e.getMessage());
            return new CountryDb(new int[0], new int[0], new String[0]);
        }
    }

    private static boolean needsRefresh(Path file) throws IOException {
        if (!Files.isRegularFile(file) || Files.size(file) < 100_000) {
            return true;
        }
        Instant modified = Files.getLastModifiedTime(file).toInstant();
        return modified.isBefore(Instant.now().minus(Duration.ofDays(32)));
    }

    private static void download(Path file) throws IOException, InterruptedException {
        HttpClient client = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NORMAL)
                .connectTimeout(Duration.ofSeconds(15))
                .build();
        YearMonth month = YearMonth.now();
        IOException last = null;
        for (int i = 0; i < 3; i++) {
            String url = "https://download.db-ip.com/free/dbip-country-lite-" + month.minusMonths(i) + ".csv.gz";
            try {
                HttpRequest request = HttpRequest.newBuilder(URI.create(url))
                        .timeout(Duration.ofSeconds(60))
                        .header("User-Agent", "CheckVpn/1.0")
                        .GET()
                        .build();
                HttpResponse<byte[]> response = client.send(request, HttpResponse.BodyHandlers.ofByteArray());
                if (response.statusCode() != 200 || response.body().length < 100_000) {
                    last = new IOException(url + " -> " + response.statusCode());
                    continue;
                }
                Path tmp = file.resolveSibling(file.getFileName() + ".tmp");
                Files.write(tmp, response.body());
                Files.move(tmp, file, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                Log.info("Скачана база стран: " + url);
                return;
            } catch (IOException e) {
                last = e;
            }
        }
        throw last == null ? new IOException("db-ip недоступен") : last;
    }

    private static CountryDb read(BufferedReader reader) throws IOException {
        record Range(int start, int end, String code) {
        }
        ArrayList<Range> ranges = new ArrayList<>();
        String line;
        while ((line = reader.readLine()) != null) {
            if (line.isBlank() || line.charAt(0) == '#') {
                continue;
            }
            String[] parts = line.split(",");
            if (parts.length < 3 || !Ip.isIpv4(parts[0]) || !Ip.isIpv4(parts[1])) {
                continue;
            }
            String code = parts[2].trim().toUpperCase(java.util.Locale.ROOT);
            if (code.length() != 2) {
                continue;
            }
            int start = Ip.toInt(parts[0]);
            int end = Ip.toInt(parts[1]);
            if (Integer.compareUnsigned(start, end) > 0) {
                continue;
            }
            ranges.add(new Range(start, end, code));
        }
        ranges.sort((left, right) -> Integer.compareUnsigned(left.start, right.start));
        int[] starts = new int[ranges.size()];
        int[] ends = new int[ranges.size()];
        String[] countries = new String[ranges.size()];
        for (int i = 0; i < ranges.size(); i++) {
            Range range = ranges.get(i);
            starts[i] = range.start;
            ends[i] = range.end;
            countries[i] = range.code;
        }
        return new CountryDb(starts, ends, countries);
    }
}

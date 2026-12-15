package check.vpn;

import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

final class Commander {
    record Result(int code, String out) {
    }

    private static final ExecutorService IO = Executors.newCachedThreadPool(r -> {
        Thread thread = new Thread(r, "check-cmd");
        thread.setDaemon(true);
        return thread;
    });

    private Commander() {
    }

    static Result run(Duration timeout, String... cmd) throws IOException, InterruptedException {
        return run(timeout, StandardCharsets.UTF_8, cmd);
    }

    static Result run(Duration timeout, Charset charset, String... cmd) throws IOException, InterruptedException {
        ProcessBuilder builder = new ProcessBuilder(cmd);
        builder.redirectErrorStream(true);
        Map<String, String> env = builder.environment();
        String path = env.getOrDefault("PATH", "");
        if (!path.contains("/usr/sbin")) {
            env.put("PATH", "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:" + path);
        }
        Process process = builder.start();
        Future<byte[]> output = IO.submit(() -> process.getInputStream().readAllBytes());
        boolean finished = process.waitFor(timeout.toMillis(), TimeUnit.MILLISECONDS);
        if (!finished) {
            process.destroyForcibly();
            output.cancel(true);
            throw new IOException("Таймаут команды: " + cmd[0]);
        }
        try {
            String text = new String(output.get(5, TimeUnit.SECONDS), charset);
            return new Result(process.exitValue(), text);
        } catch (TimeoutException | ExecutionException e) {
            throw new IOException("Не прочитал вывод " + cmd[0] + ": " + e.getMessage(), e);
        }
    }

    /** Запускает команду и не ждёт её: окно предупреждения не должно останавливать сторож. */
    static void start(String... cmd) throws IOException {
        ProcessBuilder builder = new ProcessBuilder(cmd);
        builder.redirectOutput(ProcessBuilder.Redirect.DISCARD);
        builder.redirectError(ProcessBuilder.Redirect.DISCARD);
        builder.start();
    }
}

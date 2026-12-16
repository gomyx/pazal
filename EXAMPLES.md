# pazal examples

Worked examples for pazal: each one shows a small input with a self signed problem and the exact report it produces.

## Example 1

```
$ pazal sample1.txt
pazal: certificate 1: warn (self signed)
```

Exit status: 1.

## Example 2

```
$ pazal sample2.txt
pazal: certificate 2: warn (self signed)
```

Exit status: 1.

## Example 3

```
$ pazal sample3.txt
pazal: certificate 3: fix (self signed)
```

Exit status: 1.

